/**
 * The macOS `.dmg` is packed with `hdiutil create`, not with the bundler's `bundle_dmg.sh`.
 *
 * `bundle_dmg.sh` mounts a writable interstitial image so Finder can place the icons, then **ejects**
 * it and retries on EBUSY. On a headless runner something is still reading the fresh volume
 * (Spotlight's `mds` starts indexing it the moment it appears) and after three attempts the build
 * dies with `hdiutil: couldn't eject "disk2" - Resource busy` — exactly how the first macOS CI run
 * failed. `--skip-jenkins`, which tauri passes when `CI=true`, drops the AppleScript but keeps the
 * mount/eject step, so it does not help.
 *
 * `hdiutil create -srcfolder` mounts nothing at all: it packs a folder into an image. The folder
 * holds the `.app` and the usual `Applications` symlink, so the drag-and-drop a Mac user expects
 * still works — what is missing is the icon arrangement and background picture of the fancy layout.
 */
import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

/**
 * `…_arm64.dmg` / `…_x64.dmg` — the architecture spelling `publish-downloads.mjs` reads out of the
 * file name (`aarch64` would work too, it is in its alias table).
 */
export function dmgFileName({ productName, version, arch = process.arch }) {
  const label = arch === 'arm64' ? 'arm64' : 'x64';
  return `${productName}_${version}_${label}.dmg`;
}

/**
 * Copy the `.app` into `stagingDir` and add the `Applications` link the user drags onto. The copy is
 * required: a symlink inside the image would point out of it. `ditto` rather than `cp -R` because it
 * also carries the extended attributes and the resource fork a bundle may have.
 */
export function stageDmgSource(appPath, stagingDir, { volumeLink = '/Applications' } = {}) {
  mkdirSync(stagingDir, { recursive: true });
  execFileSync('ditto', [appPath, join(stagingDir, appPath.split(/[\\/]/).pop())], {
    stdio: 'inherit',
  });
  symlinkSync(volumeLink, join(stagingDir, 'Applications'), 'dir');
  return stagingDir;
}

/** Pack `sourceDir` into `outPath` (UDZO = zlib-compressed, read-only) and return `outPath`. */
export function createDmg({ sourceDir, outPath, volumeName }) {
  mkdirSync(dirname(outPath), { recursive: true });
  execFileSync(
    'hdiutil',
    ['create', '-volname', volumeName, '-srcfolder', sourceDir, '-ov', '-format', 'UDZO', outPath],
    { stdio: 'inherit' },
  );
  return outPath;
}

/** Staging folder that is removed again even when `hdiutil` exits non-zero. */
export function withDmgSource(appPath, run) {
  const stagingDir = mkdtempSync(join(tmpdir(), 'oo-dmg-'));
  try {
    stageDmgSource(appPath, stagingDir);
    return run(stagingDir);
  } finally {
    rmSync(stagingDir, { recursive: true, force: true });
  }
}
