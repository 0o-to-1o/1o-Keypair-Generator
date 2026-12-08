// `node scripts/with-backend.mjs <rust|zeta> <node-script> [args…]`
//
// One naming rule for every build: `npm run keypair:<surface>:<action>:<backend>`. The backend is a
// **build-time** switch (`VITE_KEYPAIR_BACKEND`), so it has to be in the environment of the process
// that runs `vite build` — and the obvious spelling (`VITE_KEYPAIR_BACKEND=zeta npm run …`) only
// works in a POSIX shell. This wrapper does the same on Windows: it starts the target script with
// the variable set (`zeta`) or removed (`rust` — an inherited value from the shell must not decide
// which build comes out).
//
// `zeta` also fails **here** when the module was never built: the app would otherwise start and
// answer the first derivation with "the Zeta module is missing". A build that cannot work should
// stop before it produces a binary.

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const backend = String(process.argv[2] ?? '')
  .trim()
  .toLowerCase();
const target = process.argv[3];
const rest = process.argv.slice(4);

if (backend !== 'rust' && backend !== 'zeta') {
  console.error('Usage: node scripts/with-backend.mjs <rust|zeta> <node-script> [args…]');
  process.exit(2);
}
if (!target) {
  console.error('Missing the script to run — e.g. `… zeta scripts/build-portable.mjs`.');
  process.exit(2);
}

const modulePath = join(root, 'public', 'zeta', 'keypair_generator.wasm');
if (backend === 'zeta' && !existsSync(modulePath)) {
  console.error(
    `[backend] the Zeta module is missing (${modulePath.replace(`${root}\\`, '').replace(`${root}/`, '')}).\n` +
      '[backend] build it first:  npm run keypair:module:zeta   (LLVM 21 + wasm-ld; WSL works on Windows)',
  );
  process.exit(1);
}

const env = { ...process.env };
if (backend === 'zeta') env.VITE_KEYPAIR_BACKEND = 'zeta';
else delete env.VITE_KEYPAIR_BACKEND;

console.log(`[backend] ${backend}${backend === 'zeta' ? ' (public/zeta/keypair_generator.wasm)' : ''}`);

const child = spawnSync(process.execPath, [resolve(root, target), ...rest], {
  cwd: root,
  env,
  stdio: 'inherit',
});
if (child.error) {
  console.error(`[backend] could not start ${target}: ${child.error.message}`);
  process.exit(1);
}
process.exit(child.status ?? 1);
