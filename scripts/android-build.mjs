// `npm run android:build` — capture guard, version stamp, Gradle, then collect the APKs.
//
// The steps live in one script because `--since` has to be the **start** of the build: if npm
// chained them, the collect step could only measure its own start, which is always newer than the
// APK Gradle just wrote (measured: everything was discarded as "older than --since").
import { execFileSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { ensureAndroidCaptureGuard } from './lib/android-capture-guard.mjs';
import { ensureAndroidSigning } from './lib/android-signing.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const startedAt = Date.now();

/**
 * Runs a JS entry with the current Node. Not `npx`: Node 26 refuses to spawn the `npx.cmd` shim
 * without a shell (EINVAL), and a shell would split arguments at the spaces in this repository path.
 */
const runNode = (script, args = []) =>
  execFileSync(process.execPath, [script, ...args], { cwd: ROOT, stdio: 'inherit' });

const tauriCli = join(ROOT, 'node_modules', '@tauri-apps', 'cli', 'tauri.js');

// `FLAG_SECURE` must be in the activity *before* Gradle compiles it — see the comment in
// `lib/android-capture-guard.mjs` for why it cannot be committed with the generated project.
const guard = ensureAndroidCaptureGuard(ROOT);
console.log(
  guard.state === 'missing'
    ? `[android] ${guard.target} not found — run \`npm run android:init\` first.`
    : `[android] screen-capture guard: ${guard.state}`,
);

// Tauri only writes `tauri.properties` on `android init` and never refreshes it — without this the
// APK would carry the version of the first initialisation.
runNode('scripts/android-version.mjs');

// Release signing. Without it Gradle emits `…-release-unsigned.apk`, which **cannot be installed**
// at all. The keystore lives in `tmp-secret/` (gitignored) and is the app's identity — see
// `lib/android-signing.mjs`.
const signing = ensureAndroidSigning(ROOT);
console.log(
  signing.state === 'missing'
    ? '[android] generated project not found — run `npm run android:init` first'
    : signing.state === 'no-keystore'
      ? '[android] no release keystore — the APK will be UNSIGNED and not installable'
      : `[android] release signing ${signing.state === 'patched' ? 'wired into Gradle' : 'already wired'}`,
);

// **Per ABI, and only the two that exist on phones.** A universal APK carried four Rust libraries
// (`arm64-v8a` 7.9 MB, `armeabi-v7a` 6.1 MB, `x86` 8.7 MB, `x86_64` 8.4 MB = 31 MB of 32.8 MB);
// `x86` has had no devices since Android 9 and `x86_64` only lives in emulators, so ~17 MB went to
// nobody. `--split-per-abi` writes one APK per ABI into `apk/<abi>/<variant>/`, which is exactly the
// folder layout `android-collect.mjs` turns into the target (`android-arm64-v8a`, …).
// Emulator builds: `npm run android:build -- --target x86_64` (see the flag handling below).
const requestedTargets = (() => {
  const index = process.argv.indexOf('--target');
  if (index === -1) return ['aarch64', 'armv7'];
  return process.argv.slice(index + 1).filter(value => !value.startsWith('--'));
})();

runNode(tauriCli, ['android', 'build', '--apk', '--split-per-abi', '--target', ...requestedTargets]);
runNode('scripts/android-collect.mjs', ['--since', String(startedAt)]);
