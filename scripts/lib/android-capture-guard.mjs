// Android screen-capture guard — `FLAG_SECURE` on the generated activity.
//
// `contentProtected` in `tauri.conf.json` is a macOS/Windows setting (Windows:
// `WDA_EXCLUDEFROMCAPTURE`, macOS: `NSWindow.sharingType`). On Android the window is only hidden
// from screenshots, screen recordings and the recent-apps thumbnail when the **activity** sets
// `FLAG_SECURE`. A seed phrase that can be filmed off the screen defeats the point of a generator
// that stores nothing.
//
// The activity lives in `src-tauri/gen/`, which is generated and ignored. An ignore rule cannot
// re-include a file inside an ignored directory, and `tauri android init` regenerates the file — so
// the guard is (re)applied on every Android build instead of being committed. Idempotent.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** Path of the activity, relative to the project root. */
export const MAIN_ACTIVITY = 'src-tauri/gen/android/app/src/main/java/org/zeronought/keypair/MainActivity.kt';

const GUARD = [
  '',
  '    // Screen-capture guard (written by scripts/lib/android-capture-guard.mjs — see the comment there).',
  '    // Release builds are always protected; a debuggable build stays recordable for demos.',
  '    if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) {',
  '      window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)',
  '    }',
].join('\n');

/**
 * Adds the flag to `MainActivity.kt` if it is missing. Returns what happened, so the caller can log
 * it and a test can assert on it: `'missing'` (no generated project yet), `'present'` (already
 * guarded) or `'patched'`.
 */
export function ensureAndroidCaptureGuard(root) {
  const target = join(root, MAIN_ACTIVITY);
  if (!existsSync(target)) return { state: 'missing', target };

  const source = readFileSync(target, 'utf8');
  if (source.includes('FLAG_SECURE')) return { state: 'present', target };

  let patched = source;
  if (!/^import android\.content\.pm\.ApplicationInfo$/m.test(patched)) {
    patched = patched.replace(/^(import android\.os\.Bundle)$/m, '$1\nimport android.content.pm.ApplicationInfo');
  }
  if (!/^import android\.view\.WindowManager$/m.test(patched)) {
    patched = patched.replace(/^(import android\.os\.Bundle)$/m, '$1\nimport android.view.WindowManager');
  }
  // Directly after `super.onCreate`: the window exists by then and the WebView has not painted.
  patched = patched.replace(/(\n\s*super\.onCreate\(savedInstanceState\))/, `$1\n${GUARD}`);
  if (!patched.includes('FLAG_SECURE') || !patched.includes('import android.view.WindowManager')) {
    throw new Error(`could not patch ${MAIN_ACTIVITY} — the generated activity has an unexpected shape`);
  }

  writeFileSync(target, patched, 'utf8');
  return { state: 'patched', target };
}
