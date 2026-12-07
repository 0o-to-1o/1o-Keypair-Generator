// Starts the dev server on the **Zeta** backend: `VITE_KEYPAIR_BACKEND=zeta npm run dev`, with the
// module built first if it is missing.
//
// Why a script instead of an env prefix in `package.json`: `VAR=value cmd` is shell syntax that
// `cmd.exe` does not understand, and this repository has no `cross-env` dependency. Setting the
// variable in `process.env` works on every platform the app builds for.
//
// What the switch does — and what it does not:
//   * the BIP-39 seed comes from the Zeta WebAssembly module (`public/zeta/keypair_generator.wasm`),
//   * the public key at the path is derived **in Zeta** too (`mz_derive_pubkey`) and compared with
//     the Rust one before anything is shown,
//   * ECDH, the suffix scan and the backup file stay on Rust entirely (they re-derive internally).
// A missing module is an error the app shows; it never falls back to Rust silently.
//
// Usage: node scripts/start-zeta.mjs            (add --no-build to reuse an existing module)
//        WSL_DISTRO=ubuntu node scripts/start-zeta.mjs

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const MODULE = join(ROOT, 'public', 'zeta', 'keypair_generator.wasm');
const NO_BUILD = process.argv.includes('--no-build');

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: ROOT,
    stdio: 'inherit',
    shell: process.platform === 'win32' && command === 'npm',
    ...options,
  });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

if (!NO_BUILD || !existsSync(MODULE)) {
  const status = run(process.execPath, [join(HERE, 'build-zeta-wasm.mjs')]);
  if (status !== 0) process.exit(status);
}

// The Rust side is rebuilt even with `--no-build`, and that is not a typo: the Zeta path asks Rust
// for `derive_from_seed`, so a stale Rust module turns the switch into "unknown operation
// 'derive_from_seed'". Cargo reuses the artefacts, so a run without changes costs seconds.
const rustStatus = run('npm', ['run', 'wasm:build']);
if (rustStatus !== 0) process.exit(rustStatus);

console.log('[zeta] starting the dev server with VITE_KEYPAIR_BACKEND=zeta');
const status = run('npm', ['run', 'dev'], {
  env: { ...process.env, VITE_KEYPAIR_BACKEND: 'zeta' },
});
process.exitCode = status;
