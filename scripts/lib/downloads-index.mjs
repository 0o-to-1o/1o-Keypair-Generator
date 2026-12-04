/**
 * `dist-downloads` — the collected build artefacts, described by two levels of JSON.
 *
 * Ported from `0o-frontend/scripts/lib/downloads-index.mjs` and deliberately compatible with that
 * hierarchy, because the 0o download page reads exactly this shape:
 *
 * ```text
 * dist-downloads/
 * ├── index.json                                  ← one entry per (version, channel) — pointers only
 * └── <product.root>/<version>/manifest.json      ← name, os, arch, format, channel, signed, size, sha256, url
 * ```
 *
 * The folder is a **build output**, never a source: it is gitignored, and `publish-downloads.mjs`
 * uploads it as GitHub release assets (`--release <tag>`). With that flag the `url`/`manifest`
 * fields become absolute release URLs, so a downloaded manifest still points at the real files.
 *
 * Two properties are load-bearing:
 *
 * * **The files are described from the directory**, never hand-written — size and SHA-256 are read
 *   from the bytes that will actually be served, so the list cannot describe a file that changed.
 * * **Nothing is deleted by a writer.** Bundles are produced on different machines and each run only
 *   sees its own files; entries of the other machine must survive. What this run produced is passed
 *   in as `published`, what it renamed as `removed`.
 *
 * The URL carries a short content hash (`?v=…`). A CDN or browser that cached a file under the same
 * version path would otherwise keep serving the old bytes after a rebuild — measured in 0o-frontend;
 * changing the content changes the address, so a stale entry becomes unreachable instead of wrong.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const INDEX_SCHEMA = '0o.downloads.index';
const MANIFEST_SCHEMA = '0o.downloads.manifest';
const SCHEMA_VERSION = 1;
const INDEX_FILE = 'index.json';
const MANIFEST_FILE = 'manifest.json';
/** A version folder is `0.1.0` — anything else (a stray `tmp`) is not a release. */
const VERSION_DIR = /^\d+\.\d+\.\d+$/;
/** The most "stable" channel of a version is listed first. */
const CHANNEL_RANK = { stable: 0, prod: 0, test: 1, dev: 2 };

/**
 * The products this repository publishes — **one** source for order, folder and display name.
 * `root` is both the folder under `public/downloads` and the URL slug; keeping it free of spaces
 * means a link survives copy/paste, curl and Markdown without `%20`.
 */
export const DOWNLOAD_PRODUCTS = [{ root: '1o-keypair-generator', name: '1o Keypair Generator' }];

/** File extension → format key (a download page maps these to translations). */
const FORMATS = {
  exe: 'installer',
  msi: 'installer',
  appimage: 'appimage',
  deb: 'deb',
  dmg: 'dmg',
  apk: 'apk',
  zip: 'zip',
};

/** `win32-x64` / `android-universal` / `web-any` → platform and architecture. */
export function splitTarget(target) {
  const [os = '', ...rest] = String(target ?? '').split('-');
  return { os, arch: rest.join('-').replace(/-user$/, '') };
}

/** Format from the extension; an unknown extension keeps its raw value. */
export function formatOf(fileName) {
  // A name carrying `-portable` is this project's single-file build (`build-portable.mjs`), not an
  // NSIS installer — same rule as `0o-frontend/scripts/lib/downloads-index.mjs`, so the page says
  // the same thing no matter which library rewrote the manifest last.
  if (/-portable[-.]/i.test(String(fileName ?? ''))) return 'portable';
  const extension =
    String(fileName ?? '')
      .toLowerCase()
      .split('.')
      .pop() ?? '';
  return FORMATS[extension] ?? extension;
}

/** Newest version first (0.10.0 > 0.9.0 — numeric, not alphabetical). */
function compareVersionsDesc(a, b) {
  const pa = String(a).split('.').map(Number);
  const pb = String(b).split('.').map(Number);
  for (let index = 0; index < 3; index += 1) {
    if (pa[index] !== pb[index]) return pb[index] - pa[index];
  }
  return 0;
}

function readJson(file) {
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

/** Every artefact below a directory, sorted. `manifest.json`/`index.json` are metadata, not files. */
function walkFiles(directory) {
  const files = [];
  const walk = current => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name !== MANIFEST_FILE && entry.name !== INDEX_FILE) files.push(full);
    }
  };
  walk(directory);
  return files.sort();
}

function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

/**
 * `urlBase` set = release mode: the assets are served flat from `${urlBase}/<name>`, so a query
 * string (the local cache-buster below) would point nowhere.
 */
function fileUrl(root, relative, hash, urlBase) {
  const name = relative.split('/').pop();
  if (urlBase) return `${urlBase}/${name}`;
  // Content-addressed: the first 12 hex digits of the file's own SHA-256.
  return `/downloads/${root}/${relative}?v=${String(hash).slice(0, 12)}`;
}

/** The files of one version on disk (`<version>/<target>/<channel>/<file>`). */
function readVersionFiles(downloadsDir, product, version, urlBase) {
  const rootDir = path.join(downloadsDir, product.root);
  const versionDir = path.join(rootDir, version);
  return walkFiles(versionDir).map(file => {
    const relative = path.relative(rootDir, file).split(path.sep).join('/');
    const parts = relative.split('/'); // <version>/<target>/<channel>/<file>
    const target = parts[1] ?? '';
    const name = parts[parts.length - 1];
    const { os, arch } = splitTarget(target);
    const hash = sha256(file);
    return {
      name,
      os,
      arch,
      format: formatOf(name),
      channel: parts[2] ?? '',
      size: statSync(file).size,
      sha256: hash,
      target,
      file: name,
      path: relative,
      url: fileUrl(product.root, relative, hash, urlBase),
    };
  });
}

/**
 * Writes the `manifest.json` of **one** version, merging what is already there.
 *
 * `signed` is the only field that cannot be derived from a directory, so it comes per channel: the
 * two channels of one version have their own signature state, and it therefore belongs to the file,
 * not to the manifest.
 */
function writeVersionManifest(
  downloadsDir,
  product,
  version,
  signedByChannel,
  { removed = [], urlBase, signedByFile } = {},
) {
  const manifestPath = path.join(downloadsDir, product.root, version, MANIFEST_FILE);
  const previous = readJson(manifestPath);

  // Merge order (later wins): the previous manifest (possibly written by another machine) → what
  // lies here now. Entries this run renamed or deleted are dropped explicitly.
  const byPath = new Map();
  for (const file of previous?.files ?? []) byPath.set(file.path, file);
  for (const file of readVersionFiles(downloadsDir, product, version, urlBase)) byPath.set(file.path, file);
  for (const filePath of removed) byPath.delete(filePath);
  if (byPath.size === 0) return null;

  const signedFor = file => {
    // Gradle's own marker: a name with `-unsigned` never carries a signature at all (that file
    // cannot even be installed). Everything else follows the channel statement of this run — since
    // 0.2.0 the APK is signed with the release keystore (`scripts/lib/android-signing.mjs`), so the
    // old blanket rule "test-channel APKs are debug-signed" would now be a lie.
    if (/-unsigned\./i.test(file.name)) return false;
    // A statement **per file** beats the one per channel: one channel holds Windows binaries
    // (Authenticode) next to Linux binaries (no signature at all). With the channel rule alone a
    // `--unsigned` run for the Pi stamped the signed Windows `.exe` files as `signed: false`
    // (measured 2026-11-18) — the manifest then contradicts `signtool verify` on the same bytes.
    const own = signedByFile?.get(file.name);
    if (own !== undefined && own !== null) return own;
    const sameFile = previous?.files?.find(entry => entry.path === file.path)?.signed;
    return signedByChannel.get(file.channel) ?? sameFile ?? previous?.signed ?? null;
  };

  const files = [...byPath.values()]
    .map(file => ({ ...file, signed: signedFor(file) }))
    .sort((a, b) => String(a.path).localeCompare(String(b.path)));

  const manifest = {
    schema: MANIFEST_SCHEMA,
    version: SCHEMA_VERSION,
    root: product.root,
    name: product.name,
    release: version,
    updated: new Date().toISOString(),
    size: files.reduce((sum, file) => sum + (file.size ?? 0), 0),
    files,
  };

  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

/**
 * Rewrites every `manifest.json` and the `index.json` above them.
 *
 * @param {string} downloadsDir  `dist-downloads` — the folder **above** the product folders, not
 *   a product folder. Unlike the 0o script (a constant list of three products), the file lives in
 *   the product tree too; the module is generic, the list is not.
 * @param {string} [options.label]  Prefix of the log line.
 * @param {boolean|null} [options.signed]  Signature state of the entries this run published.
 * @param {Map<string, boolean|null>} [options.signedByFile]  Per-file signature state (file name →
 *   signed), which wins over the per-channel statement — one channel can hold signed and unsigned
 *   artefacts side by side (Windows `.exe` next to a Linux binary).
 * @param {Array<{root:string, version:string, channel:string}>} [options.published]  What this run wrote.
 * @param {Array<{root:string, version:string, path:string}>} [options.removed]  What this run renamed/deleted.
 * @param {string} [options.urlBase]  Release base (`…/releases/download/<tag>`); without it the
 *   `url`/`manifest` fields stay repository-relative.
 * @returns {object} The written `index.json`.
 */
export function writeDownloadsIndex(
  downloadsDir,
  { label = 'downloads', signed = null, signedByFile, published = [], removed = [], urlBase } = {},
) {
  const indexPath = path.join(downloadsDir, INDEX_FILE);
  const previous = readJson(indexPath);

  const products = DOWNLOAD_PRODUCTS.map(product => {
    const rootDir = path.join(downloadsDir, product.root);
    let versionsOnDisk = [];
    try {
      versionsOnDisk = readdirSync(rootDir, { withFileTypes: true })
        .filter(entry => entry.isDirectory() && VERSION_DIR.test(entry.name))
        .map(entry => entry.name);
    } catch {
      versionsOnDisk = [];
    }

    const refs = new Map();
    const key = (version, channel) => `${version}|${channel}`;

    for (const version of versionsOnDisk) {
      const files = readVersionFiles(downloadsDir, product, version, urlBase);
      const publishedChannels = published
        .filter(entry => entry.root === product.root && entry.version === version)
        .map(entry => entry.channel);
      const previousManifest = readJson(path.join(rootDir, version, MANIFEST_FILE));

      const signedByChannel = new Map();
      for (const channel of new Set([...files.map(file => file.channel).filter(Boolean), ...publishedChannels])) {
        signedByChannel.set(
          channel,
          publishedChannels.includes(channel)
            ? signed
            : (previousManifest?.files?.find(file => file.channel === channel)?.signed ?? null),
        );
      }

      const manifest = writeVersionManifest(downloadsDir, product, version, signedByChannel, {
        removed: removed
          .filter(entry => entry.root === product.root && entry.version === version)
          .map(entry => entry.path),
        urlBase,
        signedByFile,
      });
      if (!manifest) continue;

      // Flat in the release: every version is its own tag, so `manifest.json` is unambiguous there.
      const manifestPath = urlBase
        ? `${urlBase}/${MANIFEST_FILE}`
        : `/downloads/${product.root}/${version}/${MANIFEST_FILE}`;
      for (const [channel, channelSigned] of signedByChannel) {
        refs.set(key(version, channel), {
          version,
          channel,
          signed: channelSigned,
          manifest: manifestPath,
          // Number of files in **this** channel. No `size`/checksums here on purpose: both are per
          // file in the manifest, so the index stays a list of pointers.
          files: manifest.files.filter(file => file.channel === channel).length,
        });
      }
    }

    // Versions of another machine: keep their pointers as long as their manifest exists. A pointer
    // written in release mode is an absolute URL — it cannot (and must not) be checked locally.
    for (const ref of previous?.products?.find(entry => entry.root === product.root)?.releases ?? []) {
      const entryKey = key(ref.version, ref.channel);
      if (refs.has(entryKey)) continue;
      if (/^https?:\/\//i.test(String(ref.manifest ?? ''))) {
        refs.set(entryKey, ref);
        continue;
      }
      const manifestFile = path.join(
        downloadsDir,
        String(ref.manifest ?? '')
          .replace(/^\/downloads\//, '')
          .split('/')
          .join(path.sep),
      );
      if (existsSync(manifestFile)) refs.set(entryKey, ref);
    }

    const releases = [...refs.values()].sort(
      (a, b) =>
        compareVersionsDesc(a.version, b.version) || (CHANNEL_RANK[a.channel] ?? 9) - (CHANNEL_RANK[b.channel] ?? 9),
    );
    const before = previous?.products?.find(entry => entry.root === product.root);
    return {
      root: product.root,
      name: product.name,
      updated: releases.length > 0 ? new Date().toISOString() : (before?.updated ?? null),
      releases,
    };
  });

  const index = { schema: INDEX_SCHEMA, version: SCHEMA_VERSION, updated: new Date().toISOString(), products };
  writeFileSync(indexPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8');

  const releaseCount = products.reduce((sum, product) => sum + product.releases.length, 0);
  const fileCount = products.reduce(
    (sum, product) => sum + product.releases.reduce((count, ref) => count + (ref.files ?? 0), 0),
    0,
  );
  const described = products.filter(product => product.releases.length > 0).map(product => product.root);
  console.log(
    `[${label} index] ${described.length} product(s) (${described.join(', ') || 'no files'}), ` +
      `${releaseCount} release(s), ${fileCount} file(s) → ${path.relative(process.cwd(), indexPath)}`,
  );
  return index;
}

// `node scripts/lib/downloads-index.mjs` refreshes the JSON files by hand (release base via
// `--url-base <…/releases/download/<tag>>` when the result is meant for a release).
const SELF = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  const baseIndex = process.argv.indexOf('--url-base');
  writeDownloadsIndex(path.resolve(path.dirname(SELF), '..', '..', 'dist-downloads'), {
    label: 'downloads-index',
    urlBase: baseIndex >= 0 ? process.argv[baseIndex + 1] : undefined,
  });
}
