// `npm run android:build` ends here: Gradle writes the APK to `src-tauri/gen/android/app/build/
// outputs/apk/<abi>/<variant>/` — a generated, gitignored tree nobody finds. This script collects
// it into `dist-android/`.
//
// The ABI folder is the source of the target (`apk/universal` → `android-universal`), not the file
// name: Gradle calls every variant `app-<variant>.apk`.
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const sinceIndex = args.indexOf('--since');
const since = sinceIndex >= 0 ? args[sinceIndex + 1] : null;
const OUTPUT = join(ROOT, 'src-tauri', 'gen', 'android', 'app', 'build', 'outputs', 'apk');
const DIST = join(ROOT, 'dist-android');

const version = readFileSync(join(ROOT, 'src-tauri', 'Cargo.toml'), 'utf8').match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!version) {
  console.error('[android] no version in src-tauri/Cargo.toml');
  process.exit(2);
}

if (!existsSync(OUTPUT)) {
  console.error(`[android] no Gradle output at ${OUTPUT} — run \`npm run android:build\` first`);
  process.exit(1);
}

/** Every `.apk` below `apk/<abi>/<variant>/`, newest variant per ABI wins. */
const byAbi = new Map();
for (const abi of readdirSync(OUTPUT, { withFileTypes: true })) {
  if (!abi.isDirectory()) continue;
  for (const variant of readdirSync(join(OUTPUT, abi.name), { withFileTypes: true })) {
    if (!variant.isDirectory()) continue;
    const directory = join(OUTPUT, abi.name, variant.name);
    for (const name of readdirSync(directory)) {
      if (!name.endsWith('.apk')) continue;
      const file = join(directory, name);
      const modified = statSync(file).mtimeMs;
      const previous = byAbi.get(abi.name);
      if (!previous || modified > previous.modified) {
        byAbi.set(abi.name, { file, abi: abi.name, variant: variant.name, name, modified });
      }
    }
  }
}

if (byAbi.size === 0) {
  console.error(`[android] no .apk below ${OUTPUT}`);
  process.exit(1);
}

mkdirSync(DIST, { recursive: true });

// `dist-android/` is the drop folder of **this** run: old APKs of the same version (a different ABI
// list, an old file name) would otherwise be collected, although this build never made them.
for (const stale of readdirSync(DIST)) {
  if (/\.apk$/i.test(stale) && stale.includes(`-v${version}-android-`)) {
    rmSync(join(DIST, stale), { force: true });
    console.log(`[android] removed stale artefact: dist-android/${stale}`);
  }
}

/**
 * Gradle/NDK names the folders `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`; this Tauri version writes
 * `arm64`/`arm` instead. The collected filenames use the stable target labels `arm64` and `armv7`;
 * without the mapping, `arm` would be ambiguous.
 */
const ABI_LABEL = {
  'arm64-v8a': 'arm64',
  arm64: 'arm64',
  'armeabi-v7a': 'armv7',
  arm: 'armv7',
  x86: 'x86',
  x86_64: 'x86_64',
  universal: 'universal',
};

for (const apk of byAbi.values()) {
  // Artefacts from **earlier** runs stay behind in the build folder (`--split-per-abi` only writes
  // the ABI folders it is building right now). An old `universal` APK would otherwise be collected
  // again, although this run never built it at all.
  if (since !== null && apk.modified < Number(since) - 1000) {
    console.log(`[android] skipped (older than --since): ${apk.name} in apk/${apk.abi}`);
    continue;
  }
  // `unsigned`/`debug` stay in the name: whoever downloads it must see that no keystore signed it.
  const marker = /unsigned/i.test(apk.name) ? '-unsigned' : /debug/i.test(apk.variant) ? '-debug' : '';
  const abi = ABI_LABEL[apk.abi] ?? apk.abi;
  const name = `1o-keypair-generator-v${version}-android-${abi}-${apk.variant}${marker}.apk`;
  copyFileSync(apk.file, join(DIST, name));
  console.log(`[android] ${apk.file.replace(`${ROOT}\\`, '')} → dist-android/${name}`);
}
