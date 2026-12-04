/**
 * Locating `signtool.exe` and asking it whether a file is really signed.
 *
 * Two places need this: `scripts/sign-windows.mjs` (signing itself) and `scripts/publish-downloads.mjs`
 * (`--signed` must not be a claim without proof — a manifest that says `signed: true` for an unsigned
 * file is worse than one that says nothing).
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { delimiter, join } from 'node:path';

/** `signtool.exe` from PATH, else the newest Windows SDK that ships one, else `null`. */
export function findSignTool() {
  const onPath = (process.env.PATH ?? '')
    .split(delimiter)
    .filter(Boolean)
    .map(directory => join(directory, 'signtool.exe'))
    .find(candidate => existsSync(candidate));
  if (onPath) return onPath;

  const kits = 'C:\\Program Files (x86)\\Windows Kits\\10\\bin';
  if (existsSync(kits)) {
    const versions = readdirSync(kits, { withFileTypes: true })
      .filter(entry => entry.isDirectory() && /^\d+(?:\.\d+){1,3}$/.test(entry.name))
      .map(entry => entry.name)
      // Newest first — the SDK puts its version in the folder name.
      .sort((a, b) => {
        const left = a.split('.').map(Number);
        const right = b.split('.').map(Number);
        for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
          const delta = (right[index] ?? 0) - (left[index] ?? 0);
          if (delta !== 0) return delta;
        }
        return 0;
      });
    for (const version of versions) {
      const candidate = join(kits, version, 'x64', 'signtool.exe');
      if (existsSync(candidate)) return candidate;
    }
  }
  const legacy = 'C:\\Program Files (x86)\\Windows Kits\\8.1\\bin\\x64\\signtool.exe';
  return existsSync(legacy) ? legacy : null;
}

/** Windows file formats that carry an Authenticode signature. */
export const SIGNABLE = /\.(exe|msi|dll|sys)$/i;

/**
 * `true` only when `signtool verify /pa` accepts the file **and** there is a signature at all.
 *
 * `/pa` = Authenticode policy: that is the question a user asks ("is this signed by someone the
 * system can check?"). A self-signed certificate still passes here — it is a real signature, just
 * not vouched for by a certificate authority (see `README.md`, signing section).
 */
export function isSignedFile(file, signTool = findSignTool()) {
  if (!signTool || !SIGNABLE.test(file)) return null;
  try {
    execFileSync(signTool, ['verify', '/pa', file], { stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}
