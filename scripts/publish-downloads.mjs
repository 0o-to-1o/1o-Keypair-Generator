/**
 * `node scripts/publish-downloads.mjs` — collects built artefacts into `dist-downloads/` and refreshes
 * the two JSON levels (`index.json`, `<version>/manifest.json`), see `lib/downloads-index.mjs`.
 *
 * **The builds belong in a GitHub Release, not in the repository.** `dist-downloads/` is a build
 * output (gitignored); `--release <tag>` uploads everything in it as release assets, so a clone
 * stays small and `index.json`/`manifest.json` still describe the bytes that are served (size and
 * SHA-256 are computed from the files, never written by hand).
 *
 * The layout it produces (same hierarchy as `0o-frontend`):
 *
 * ```text
 * dist-downloads/1o-keypair-generator/<version>/<target>/<channel>/<file>
 *   win32-x64/test/1o-keypair-generator-0.2.1-win32-x64-portable-test.exe
 *   linux-arm64/test/1o-keypair-generator-0.2.1-linux-arm64.AppImage
 *   android-arm64/test/1o-keypair-generator-0.2.1-android-arm64-test.apk
 * ```
 *
 * Sources are **directories**, not a list of filenames: whatever a build dropped into one of them
 * is published. That is what makes a Linux run on the Pi and a Windows run here merge into the same
 * version instead of overwriting each other.
 *
 * `--since <epoch-ms>` discards artefacts older than that stamp. Use a build's start time to avoid
 * including outputs left by an earlier failed run.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DOWNLOAD_PRODUCTS, writeDownloadsIndex } from './lib/downloads-index.mjs';
import { isProductArtifact } from './lib/product-artifact.mjs';
import { extensionOf, hasRealExtension } from './lib/artifact-name.mjs';
import { findSignTool, isSignedFile, SIGNABLE } from './lib/signtool.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PRODUCT = DOWNLOAD_PRODUCTS[0];
const packageJson = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
const tauriConfig = JSON.parse(readFileSync(join(ROOT, 'src-tauri', 'tauri.conf.json'), 'utf8'));
const productIdentity = { packageName: packageJson.name, productName: tauriConfig.productName };
/** Build output, **not** a source folder — the repository carries no binaries (see the header). */
const DOWNLOADS = join(ROOT, 'dist-downloads');
/** Release assets are addressed through this repository; override with `--repo owner/name`. */
const DEFAULT_REPO = '0o-to-1o/1o-Keypair-Generator';

const args = process.argv.slice(2);
const flag = name => args.includes(name);
const value = name => {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
};

const channel = value('--channel') ?? 'stable';
const signed = flag('--signed') ? true : flag('--unsigned') ? false : null;
const since = value('--since') ? Number(value('--since')) : null;
const dryRun = flag('--dry-run');
/** `--release v0.1.0` uploads the collected files as assets of that GitHub release. */
const releaseTag = value('--release');
const repo = value('--repo') ?? DEFAULT_REPO;
/** Release assets are served from this base, so `manifest.json` can carry absolute URLs. */
const urlBase = releaseTag ? `https://github.com/${repo}/releases/download/${releaseTag}` : undefined;

if (!['stable', 'test', 'dev'].includes(channel)) {
  console.error(`[publish] unknown channel '${channel}' — stable, test or dev`);
  process.exit(2);
}
if (since !== null && !Number.isFinite(since)) {
  console.error('[publish] --since needs an epoch in milliseconds');
  process.exit(2);
}

/**
 * The **release** version is `package.json`'s (`version.mjs` service `app`), the same one
 * `build-portable.mjs` puts into the file name. Reading `src-tauri/Cargo.toml` here instead made
 * the two drift: a bumped `app` produced `…-v0.4.1-…exe` that was then filed under `0.4.2/`
 * (measured 2026-11-18 — shell was 0.4.2 while app was 0.4.1). The folder and the artefact name
 * must come from one source, otherwise the manifest promises a version the file does not carry.
 * `app_info` may report the shell's number; that is a display concern, not a naming one.
 */
function appVersion() {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  if (!/^\d+\.\d+\.\d+$/.test(pkg.version ?? '')) throw new Error('no version in package.json');
  return pkg.version;
}

const version = appVersion();

/**
 * `1o-keypair-generator-v0.2.1-win32-x64-portable-test.exe` → `win32-x64`; the Gradle name
 * `…-android-universal-release-unsigned.apk` → `android-universal`.
 *
 * The version is cut out first, then the **first** platform token decides, and the architecture is
 * only taken when the next token really is one — `release`/`unsigned`/`debug` in a Gradle name are
 * build variants, not architectures.
 *
 * Tauri's Linux bundles carry **neither** in the stem (`1o Keypair Generator_0.6.0_amd64.deb`),
 * and a publish run can collect another platform's artefacts: the CI builds on Windows, Linux x64
 * and Linux arm64 and publishes them in one go. The extension therefore names the platform when the
 * file name does not, and `amd64`/`aarch64` are Rust's spelling of `x64`/`arm64`.
 */
const OS_BY_EXTENSION = {
  exe: 'win32',
  msi: 'win32',
  deb: 'linux',
  appimage: 'linux',
  rpm: 'linux',
  dmg: 'darwin',
  pkg: 'darwin',
  apk: 'android',
  aab: 'android',
};
const ARCH_ALIASES = { amd64: 'x64', aarch64: 'arm64', i686: 'x86', i386: 'x86' };

function targetOf(name, extension = extensionOf(name)) {
  const stem = name.replace(/\.[A-Za-z0-9]+$/, '');
  const withoutVersion = stem
    .replace(new RegExp(`-v?${version.replace(/\./g, '\\.')}(?=-|$)`), '')
    .replace(new RegExp(`-v?${version.replace(/\./g, '\\.')}$`), '');
  // `-`, `_` and space all separate tokens: `…-win32-x64-…` as well as `…_0.6.0_amd64.deb`.
  const parts = withoutVersion.split(/[-_ ]+/);
  const oses = ['win32', 'windows', 'linux', 'darwin', 'macos', 'android', 'web'];
  const architectures = ['x64', 'x86', 'ia32', 'arm64', 'armv7', 'arm', 'universal', 'any'];
  const archToken = parts.map(part => ARCH_ALIASES[part] ?? part).find(part => architectures.includes(part));
  const start = parts.findIndex(part => oses.includes(part));
  if (start < 0) {
    const os = OS_BY_EXTENSION[extension];
    if (os) return `${os}-${archToken ?? process.arch}`;
    return `${process.platform}-${process.arch}`;
  }
  const [os, next] = parts.slice(start);
  const arch = ARCH_ALIASES[next] ?? next;
  return architectures.includes(arch) ? `${os}-${arch}` : os;
}

/** `/`-normalised, so the manifest reads the same on every machine. */
const posix = file => file.split('\\').join('/');

/**
 * The portable single file carries `-portable` in its name (`build-portable.mjs`); an installer
 * does not. Two files of the same extension can therefore be the **same** target without being the
 * same artefact — see the stale-file rule below and `formatOf` in `lib/downloads-index.mjs`.
 */
const isPortable = name => /-portable([-.]|$)/i.test(String(name ?? ''));

/**
 * The backend marker in a build output — `-rust` or `-zeta`, appended by `build-test.yml` before the
 * extension (`…-portable-zeta`, `…-amd64-zeta.deb`). It has to survive into the published name: target,
 * format and channel are identical, so without it both variants map to one name and one of them is
 * silently lost.
 *
 * Matched as a **component** (`-zeta.`, `-zeta-`, or at the end), because this is asked of two kinds
 * of names: the file as built (`…-portable-zeta`) **and** the name as published
 * (`…-portable-zeta-test`). An anchored match (`/-zeta(\.[^.]+)?$/`) looked right and was wrong: the
 * sweep that removes stale neighbours reads published names, so it saw `false` for
 * `…-portable-zeta-test` and deleted the zeta `.deb`/`.AppImage`/`.exe` it had just written — the
 * extensionless portable survived only because the sweep skips files without an extension
 * (measured 2026-12-08: release had the zeta portable and none of the zeta installers).
 */
function backendOf(name) {
  const text = String(name ?? '');
  if (/-zeta([-.]|$)/i.test(text)) return 'zeta';
  if (/-rust([-.]|$)/i.test(text)) return 'rust';
  return '';
}

const sources = [join(ROOT, 'dist-portable'), join(ROOT, 'dist-bundles'), join(ROOT, 'dist-android')];

const collected = [];
const discarded = [];

for (const source of sources) {
  if (!existsSync(source)) continue;
  for (const entry of readdirSync(source, { withFileTypes: true })) {
    if (!entry.isFile() || !isProductArtifact(entry.name, productIdentity)) continue;
    // Checksums, logs and notes are not artefacts — the manifest computes its own sha256.
    if (/\.(sha256|txt|log|json)$/i.test(entry.name)) continue;

    const file = join(source, entry.name);
    const modified = statSync(file).mtimeMs;
    if (since !== null && modified < since - 1000) {
      discarded.push({ source: posix(file), modified: new Date(modified).toISOString() });
      continue;
    }

    const target = targetOf(entry.name);
    const extension = extensionOf(entry.name);
    // `-portable` survives into the published name: `formatOf` (and the download page) reads it from
    // there, and a single-file `.exe` is **not** an NSIS installer — without the marker the format
    // column would claim one.
    const portable = isPortable(entry.name);
    const backend = backendOf(entry.name);
    const stem =
      `${PRODUCT.root}-${version}-${target}${portable ? '-portable' : ''}${backend ? `-${backend}` : ''}` +
      `${channel === 'stable' ? '' : `-${channel}`}`;
    const destinationDir = join(DOWNLOADS, PRODUCT.root, version, target, channel);
    // A collected file may still have **no** extension (an old `-portable` artefact from before
    // `build-portable.mjs` wrote `.bin`, or a Gradle name); `${stem}.${extension}` then produced a
    // trailing dot (`…-linux-arm64-test.`) that left `format` empty and the file unrecognisable in a
    // browser (measured 2026-11-18). The channel marker belongs to the stem, the extension only when
    // there is one — and `-portable` stays, because `formatOf` reads the format from the name.
    const name = `${stem}${extension ? `.${extension}` : ''}`;
    // What the bytes say, not what this run claims: one publish collects Windows (signable, may be
    // signed) and Linux (cannot carry Authenticode) side by side.
    const signature = isSignedFile(file);
    collected.push({
      file,
      name,
      destinationDir,
      target,
      extension,
      // `null` = not decidable here (no signtool); then the channel statement applies.
      signed: signature === null && !SIGNABLE.test(file) ? false : signature,
    });
  }
}

/**
 * **Kein Artefakt ohne echte Endung** (2026-12-12, gemeldet): `build-portable.mjs` lieferte
 * Linux/macOS als `…-0.6.22-darwin-arm64-portable-rust-test` aus. Der Save-Dialog liest den letzten
 * Punkt als Typ (`.22-darwin-arm64-portable-rust-test`), Windows bietet dafür kein Programm an,
 * macOS hat nichts, womit es die Datei öffnet. Die Regel steht hier und nicht im Build-Skript, damit
 * **jedes** künftige Skript darunter fällt: was keine bekannte Endung trägt, wird nicht
 * veröffentlicht. `.sha256`-Dateien sind hier längst aussortiert.
 */
const unnamed = collected.filter(entry => !hasRealExtension(entry.name));
if (unnamed.length > 0) {
  console.error('[publish] artefact(s) without a file extension — refusing to publish:');
  for (const entry of unnamed) console.error(`  ${posix(entry.file)}`);
  console.error(
    '  Give each one a real extension in the build script (.exe / .bin for a single file, ' +
      '.appimage / .deb / .dmg / .apk for a package), or add the format to lib/artifact-name.mjs.',
  );
  process.exit(1);
}

/**
 * Two sources can map to the **same** published name: a portable build from before the `-portable`
 * marker and the installer both become `<root>-<version>-<target>-<channel>.exe`. The manifest would
 * then carry two entries for one URL and whichever copy ran last would win silently. Fail instead of
 * guessing — the stale file is a build output (`dist-portable/`, gitignored), and `--since` is the
 * supported way to keep only this run's artefacts.
 */
const publishedNames = new Map();
for (const entry of collected) {
  const key = posix(join(entry.destinationDir, entry.name));
  const previous = publishedNames.get(key);
  if (previous) {
    console.error(
      '[publish] two artefacts map to the same published name:\n' +
        `  ${posix(previous.file)}\n  ${posix(entry.file)}\n  → ${key}\n` +
        'Remove the stale file or use --since to publish only this run.',
    );
    process.exit(1);
  }
  publishedNames.set(key, entry);
}

if (discarded.length > 0) {
  for (const entry of discarded) {
    console.warn(`[publish] DISCARDED (older than --since): ${entry.source} (${entry.modified})`);
  }
  if (collected.length === 0) {
    console.error('[publish] nothing to publish — every artefact is older than --since');
    process.exit(1);
  }
}

if (collected.length === 0) {
  console.error(
    `[publish] no artefacts found. Expected files in ${sources.map(source => posix(source).replace(`${posix(ROOT)}/`, '')).join(', ')}`,
  );
  process.exit(1);
}

// `--signed` must be provable, not asserted: a manifest that claims a signature for an unsigned file
// is worse than one that says nothing (the page would tell users to trust nothing). So every Windows
// binary in this run is checked with `signtool verify /pa` before anything is copied.
if (signed === true) {
  const signTool = findSignTool();
  if (!signTool) {
    console.error('[publish] --signed needs signtool.exe to verify the claim — install the Windows SDK');
    process.exit(1);
  }
  const windowsFiles = collected.filter(entry => SIGNABLE.test(entry.name));
  for (const entry of windowsFiles) {
    const verdict = isSignedFile(entry.file, signTool);
    if (verdict !== true) {
      console.error(`[publish] ${posix(entry.file)} is NOT signed — refusing to publish it as signed`);
      process.exit(1);
    }
  }
  if (windowsFiles.length > 0) {
    console.log(`[publish] signature verified for ${windowsFiles.length} Windows file(s)`);
  }
}

for (const entry of collected) {
  const destination = join(entry.destinationDir, entry.name);
  console.log(
    `[publish] ${dryRun ? 'would copy' : 'copy'} ${posix(entry.file).replace(`${posix(ROOT)}/`, '')} → ${posix(
      destination,
    )
      .replace(`${posix(DOWNLOADS)}\\`, '')
      .replace(`${posix(ROOT)}/`, '')}`,
  );
  if (dryRun) continue;
  mkdirSync(entry.destinationDir, { recursive: true });
  // A previous build of the **same artefact** can leave a differently named file behind (an older
  // version suffix, a renamed bundle). Only files of the same extension **and the same kind** are
  // removed: `.exe` and `.msi` live side by side in one `<version>/<target>/<channel>` folder, and
  // so do the portable single file and the installer — both are `.exe` on Windows. Deleting the
  // neighbour would leave a manifest entry pointing at nothing (measured — the exe disappeared).
  for (const stale of readdirSync(entry.destinationDir)) {
    if (stale === entry.name) continue;
    if (!stale.endsWith(`.${entry.extension}`)) continue;
    if (isPortable(stale) !== isPortable(entry.name)) continue;
    // The Rust and the Zeta build are the *same* target, channel, format and extension — only the
    // marker separates them. Without this line the zeta copy deletes the Rust one it just replaced
    // (or the other way round, by directory order).
    if (backendOf(stale) !== backendOf(entry.name)) continue;
    rmSync(join(entry.destinationDir, stale), { force: true });
  }
  copyFileSync(entry.file, destination);
}

if (dryRun) {
  console.log('[publish] dry run — index.json and manifest.json were not touched');
  process.exit(0);
}

writeDownloadsIndex(DOWNLOADS, {
  label: 'publish',
  signed,
  signedByFile: new Map(collected.map(entry => [entry.name, entry.signed])),
  published: [{ root: PRODUCT.root, version, channel }],
  urlBase,
});

const totalFiles = collected.length;
console.log(
  `[publish] ${totalFiles} file(s) in ${PRODUCT.root}/${version} · channel ${channel} · ` +
    `signed=${signed === null ? 'unknown' : signed}` +
    (releaseTag ? ` → release ${releaseTag}` : ''),
);

if (releaseTag) publishRelease(releaseTag);

/** Every file below `dist-downloads` — assets, manifests and the index sit flat in one release. */
function releaseAssets() {
  const files = [];
  const walk = directory => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const full = join(directory, entry.name);
      if (entry.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(DOWNLOADS);
  return files.sort();
}

function gh(args, { quiet = false } = {}) {
  const result = spawnSync('gh', args, { stdio: quiet ? 'ignore' : 'inherit' });
  if (result.error?.code === 'ENOENT') return { missing: true, ok: false };
  return { ok: result.status === 0 };
}

/**
 * Uploads everything in `dist-downloads` to the release with `--clobber`, so a re-run replaces the
 * assets instead of failing on duplicate names. The release is created when it does not exist yet —
 * a pushed tag alone (`git push origin v0.1.0`) leaves an empty release body.
 */
function publishRelease(tag) {
  const assets = releaseAssets();
  const hint = () => {
    console.error('[publish] the assets are in dist-downloads — attach them by hand, or install the GitHub CLI:');
    console.error('[publish]   gh auth login');
    for (const file of assets) console.error(`[publish]   ${posix(file).replace(`${posix(ROOT)}/`, '')}`);
  };

  if (gh(['--version'], { quiet: true }).missing) {
    console.error('[publish] `gh` (GitHub CLI) is not installed.');
    hint();
    process.exitCode = 1;
    return;
  }

  if (!gh(['release', 'view', tag, '--repo', repo], { quiet: true }).ok) {
    console.log(`[publish] release ${tag} does not exist yet — creating it`);
    const created = gh([
      'release',
      'create',
      tag,
      '--repo',
      repo,
      '--title',
      `${PRODUCT.name} ${version}`,
      '--notes',
      `Portable builds of ${PRODUCT.name} ${version}. The manifests describe size and SHA-256 of every asset.`,
    ]);
    if (!created.ok) {
      console.error(`[publish] could not create release ${tag}`);
      hint();
      process.exitCode = 1;
      return;
    }
  }

  if (!gh(['release', 'upload', tag, '--repo', repo, '--clobber', ...assets]).ok) {
    console.error(`[publish] upload to release ${tag} failed`);
    hint();
    process.exitCode = 1;
    return;
  }
  console.log(`[publish] ${assets.length} asset(s) → release ${tag} (${repo})`);
}
