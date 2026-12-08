/**
 * `npm run desktop:installer` — builds the OS installer bundles and copies them into
 * `dist-bundles/`, each with its SHA-256 next to it.
 *
 * `npm run desktop:installer:signed` — the same, then **Authenticode-signs** the copies before the
 * hashes are taken (a signature changes the bytes, so the order matters). Without a certificate the
 * signed run fails closed instead of shipping an unsigned "signed" build; see `sign-windows.mjs`.
 *
 * **This is the second delivery, not the first.** The app already *is* one executable with the
 * frontend compiled in, so `desktop:portable` is what we hand out: copy it to a USB stick and run
 * it, no installation, no uninstall entry, nothing in the registry. The installer is offered
 * because a large share of Windows users expect "double-click, next, done" — the portable copy stays
 * the primary single-file build (`1o-keypair-generator-<version>-<target>-portable`).
 *
 * Windows gets NSIS (`--bundles nsis`); Linux gets AppImage + `.deb`. Both land in `dist-bundles/`.
 * macOS gets `--bundles app` and the `.dmg` is packed afterwards with `hdiutil` — the bundler's own
 * `bundle_dmg.sh` hangs on a busy volume on headless runners, see `lib/macos-dmg.mjs`.
 */
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isProductArtifact } from './lib/product-artifact.mjs';
import { createDmg, dmgFileName, withDmgSource } from './lib/macos-dmg.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const tauri = JSON.parse(readFileSync(join(root, 'src-tauri', 'tauri.conf.json'), 'utf8'));
const startedAt = Date.now();
const isWindows = process.platform === 'win32';
const isMac = process.platform === 'darwin';
const outDir = join(root, 'dist-bundles');
/** Authenticode is a Windows format; a Linux `.AppImage` is signed by its own tooling. */
const signing = process.argv.includes('--sign') && isWindows;
/**
 * What the platform's bundler is asked for. Windows: NSIS. Linux: AppImage + deb (macOS has no
 * `appimage`/`deb` — asking for them fails the build). macOS: only the `.app`; the `.dmg` is packed
 * here afterwards, because the bundler's `bundle_dmg.sh` mounts and ejects an image and dies on a
 * busy volume on a headless runner (`lib/macos-dmg.mjs` says why).
 * (Notarisation is not wired yet: the `.dmg` is unsigned and Gatekeeper asks once.)
 */
const bundles = isWindows ? 'nsis' : isMac ? 'app' : 'appimage,deb';
/** Package extensions we accept; the product-name check below excludes bundler helper files. */
const ARTEFACT = /\.(exe|msi|appimage|deb|dmg)$/i;
console.log(`[installer] building (bundles: ${bundles})…`);
// Call the CLI's own entry script instead of the `npx.cmd` shim: Node 26 refuses to spawn a `.cmd`
// without a shell (EINVAL), and a shell would split the arguments of a path containing spaces.
const tauriCli = join(root, 'node_modules', '@tauri-apps', 'cli', 'tauri.js');
execFileSync(process.execPath, [tauriCli, 'build', '--bundles', bundles], {
  cwd: root,
  stdio: 'inherit',
});

// The workspace shares one target directory, so ask cargo where it is instead of guessing
// between `target/` and `src-tauri/target/`.
const metadata = JSON.parse(
  execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps'], {
    cwd: root,
    encoding: 'utf8',
  }),
);
const bundleDir = join(metadata.target_directory, 'release', 'bundle');

if (isMac) {
  const appPath = join(bundleDir, 'macos', `${tauri.productName}.app`);
  if (!existsSync(appPath)) {
    console.error(`[installer] ${appPath} is missing — did the app bundle get built?`);
    process.exit(1);
  }
  const dmgPath = join(bundleDir, 'dmg', dmgFileName({ productName: tauri.productName, version: pkg.version }));
  console.log(`[installer] packing ${dmgPath} (hdiutil create)…`);
  withDmgSource(appPath, stagingDir =>
    createDmg({ sourceDir: stagingDir, outPath: dmgPath, volumeName: tauri.productName }),
  );
}

/**
 * Everything below `bundle/`, recursively. `startedAt` ensures a bundle left by a failed build is
 * not collected as a fresh artifact.
 */
function freshArtefacts(directory) {
  const found = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    if (entry.isDirectory()) {
      found.push(...freshArtefacts(full));
      continue;
    }
    if (!ARTEFACT.test(entry.name)) continue;
    if (!isProductArtifact(entry.name, { packageName: pkg.name, productName: tauri.productName })) continue;
    if (statSync(full).mtimeMs < startedAt - 1000) continue;
    found.push(full);
  }
  return found;
}

const artefacts = freshArtefacts(bundleDir).sort();
if (artefacts.length === 0) {
  console.error(`[installer] nothing freshly built below ${bundleDir} — did the bundler fail?`);
  process.exit(1);
}

mkdirSync(outDir, { recursive: true });
const artifacts = [];
for (const source of artefacts) {
  // Keep the bundler's original name in the collected output.
  const destination = join(outDir, source.split(/[\\/]/).pop());
  copyFileSync(source, destination);
  artifacts.push(destination);
  console.log(`[installer] ${destination}`);
}

if (signing) {
  console.log('[installer] signing (Authenticode)…');
  // Sign the **copy**, then hash it: hashing first would publish a checksum that no longer matches
  // the file users download.
  for (const file of artifacts) {
    execFileSync(process.execPath, [join(root, 'scripts', 'sign-windows.mjs'), file], {
      cwd: root,
      stdio: 'inherit',
    });
  }
} else if (process.argv.includes('--sign')) {
  console.log('[installer] --sign ignored: Authenticode is a Windows format and this is not Windows');
}

for (const file of artifacts) {
  const name = file.split(/[\\/]/).pop();
  const sha256 = createHash('sha256').update(readFileSync(file)).digest('hex');
  writeFileSync(join(outDir, `${name}.sha256`), `${sha256}  ${name}\n`);
  const megabytes = (statSync(file).size / 1024 / 1024).toFixed(1);
  console.log(`[installer] ${name} (${megabytes} MB) sha256 ${sha256}`);
}
