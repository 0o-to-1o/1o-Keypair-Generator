/**
 * Android release signing — `keystore.properties` plus the Gradle wiring for it.
 *
 * An **unsigned** APK cannot be installed: Android refuses `…-release-unsigned.apk` outright. Tauri's
 * generated Gradle project ships no `signingConfigs` block, and `src-tauri/gen/` is generated and
 * ignored (an ignore rule cannot re-include a file inside an ignored directory), so the block is
 * added here on every build — the same reasoning as the `FLAG_SECURE` guard in
 * `android-capture-guard.mjs`.
 *
 * Material (never in the repository — `tmp-secret/` is gitignored):
 *   tmp-secret/ANDROID_KEYSTORE.jks        the signing key
 *   tmp-secret/ANDROID_KEYSTORE_PASSWORD   its password (also the key password)
 *
 * **This key is the app's identity.** A new keystore means a new app to Android and to Play: installed
 * users cannot update across a change, and losing the file loses the ability to publish updates for
 * ever. Back it up; do not rotate it like a token (#296's neighbours in `docs/agents/security.md`).
 *
 * Overrides: `$env:ANDROID_KEYSTORE_PATH`, `$env:KEYSTORE_PASS`, `$env:KEYSTORE_ALIAS` (default
 * `keygen`). Without a keystore the build stays **unsigned** and says so — it does not fail, because
 * `android:dev` on a device must keep working without the release key.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const KEYSTORE_PROPERTIES = 'src-tauri/gen/android/keystore.properties';
const BUILD_GRADLE = 'src-tauri/gen/android/app/build.gradle.kts';

/** Where the material may live, first hit wins. */
function resolveKeystore(root) {
  const explicit = process.env.ANDROID_KEYSTORE_PATH;
  const own = join(root, 'tmp-secret', 'ANDROID_KEYSTORE.jks');
  const path = explicit ?? own;
  if (!existsSync(path)) return null;

  const password =
    process.env.KEYSTORE_PASS ??
    (existsSync(join(root, 'tmp-secret', 'ANDROID_KEYSTORE_PASSWORD'))
      ? readFileSync(join(root, 'tmp-secret', 'ANDROID_KEYSTORE_PASSWORD'), 'utf8').trim()
      : null);
  if (!password) return null;

  return { path, password, alias: process.env.KEYSTORE_ALIAS ?? 'keygen' };
}

/**
 * Adds the signing block to `app/build.gradle.kts` (idempotent) and returns what happened:
 * `'missing'` (no generated project), `'no-keystore'`, `'present'` or `'patched'`.
 */
export function ensureAndroidSigning(root) {
  const gradle = join(root, BUILD_GRADLE);
  if (!existsSync(gradle)) return { state: 'missing' };

  const keystore = resolveKeystore(root);
  if (!keystore) return { state: 'no-keystore' };

  // Gradle reads the properties from the **root** of the generated project.
  writeFileSync(
    join(root, KEYSTORE_PROPERTIES),
    [
      '# Written by scripts/lib/android-signing.mjs — regenerate, do not edit.',
      // Gradle resolves relative paths against the module dir; an absolute path with forward
      // slashes works on Windows and Linux alike and cannot be misread as a URL.
      `storeFile=${keystore.path.split('\\').join('/')}`,
      `storePassword=${keystore.password}`,
      `keyAlias=${keystore.alias}`,
      `keyPassword=${keystore.password}`,
      '',
    ].join('\n'),
    'utf8',
  );

  let source = readFileSync(gradle, 'utf8');
  if (source.includes('signingConfigs {') && source.includes('signingConfig = signingConfigs')) {
    return { state: 'present' };
  }

  // 1. The property reader next to the existing `tauriProperties` block.
  if (!source.includes('keystoreProperties')) {
    const anchor = 'val tauriProperties = Properties().apply {';
    if (!source.includes(anchor)) {
      throw new Error(`${BUILD_GRADLE}: tauriProperties block not found — unexpected generated shape`);
    }
    const reader = [
      'val keystoreProperties = Properties().apply {',
      '    val propFile = rootProject.file("keystore.properties")',
      '    if (propFile.exists()) {',
      '        propFile.inputStream().use { load(it) }',
      '    }',
      '}',
      '',
    ].join('\n');
    source = source.replace(anchor, `${reader}${anchor}`);
  }

  // 2. A `release` signing config, created only when the properties exist.
  if (!source.includes('signingConfigs {')) {
    const anchor = 'android {';
    if (!source.includes(anchor)) {
      throw new Error(`${BUILD_GRADLE}: android block not found — unexpected generated shape`);
    }
    const block = [
      'android {',
      '    signingConfigs {',
      '        if (keystoreProperties.getProperty("storeFile") != null) {',
      '            create("release") {',
      '                storeFile = file(keystoreProperties.getProperty("storeFile"))',
      '                storePassword = keystoreProperties.getProperty("storePassword")',
      '                keyAlias = keystoreProperties.getProperty("keyAlias")',
      '                keyPassword = keystoreProperties.getProperty("keyPassword")',
      '            }',
      '        }',
      '    }',
    ].join('\n');
    source = source.replace(anchor, block);
  }

  // 3. Wire it into the release build type.
  const releaseAnchor = /getByName\("release"\) \{/;
  if (!releaseAnchor.test(source)) {
    throw new Error(`${BUILD_GRADLE}: release build type not found — unexpected generated shape`);
  }
  source = source.replace(
    releaseAnchor,
    [
      'getByName("release") {',
      '            if (keystoreProperties.getProperty("storeFile") != null) {',
      '                signingConfig = signingConfigs.getByName("release")',
      '            }',
    ].join('\n'),
  );

  writeFileSync(gradle, source, 'utf8');
  return { state: 'patched', keystore: keystore.path };
}
