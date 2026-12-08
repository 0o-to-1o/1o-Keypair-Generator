// `node scripts/start-channel.mjs <dev|test|stable|prod> [rust|zeta]`
//
// Switches to the branch of that channel (dev → dev, test → test, stable/prod → main), then starts
// the dev server there. Two axes, one script: **channel** decides the checkout and the site origin
// the app links to, **backend** decides which implementation derives (`VITE_KEYPAIR_BACKEND`).
//
// The Rust wasm is built when it is missing — the dev server needs it for the Rust side of the
// comparison, and cargo answers a second run in seconds. The Zeta module is **not** built here:
// that is the one long build in this repository, so a missing module stops with the command that
// makes it instead of starting an hour of work nobody asked for.

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const branches = { dev: 'dev', test: 'test', stable: 'main', prod: 'main' };
/** Der Wirt, den die App verlinkt (`siteOrigin()`, `SITE_ORIGIN` in `commands.rs`). */
const origins = {
  dev: 'https://dev.0o-to-1o.pro',
  test: 'https://test.0o-to-1o.pro',
  stable: 'https://0o-to-1o.pro',
  prod: 'https://0o-to-1o.pro',
};

const channel = process.argv[2];
const backend = (process.argv[3] ?? 'rust').toLowerCase();
const branch = Object.hasOwn(branches, channel) ? branches[channel] : undefined;

if (!branch) {
  console.error('Usage: npm run keypair:<dev|test|stable|prod>:<rust|zeta>');
  process.exit(2);
}
if (backend !== 'rust' && backend !== 'zeta') {
  console.error(`Unknown backend "${backend}" — use rust or zeta.`);
  process.exit(2);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, ...options });
  if (result.error) throw result.error;
  return result;
}

const status = run('git', ['status', '--porcelain', '--untracked-files=all'], { encoding: 'utf8' });
if (status.status !== 0) {
  console.error('Could not inspect the Git working tree.');
  process.exit(status.status ?? 1);
}
if (status.stdout.trim()) {
  console.error(`Refusing to switch branches with local changes:\\n${status.stdout.trim()}`);
  process.exit(1);
}

const localBranches = run('git', ['branch', '--format=%(refname:short)'], { encoding: 'utf8' });
if (localBranches.status !== 0) {
  console.error('Could not list local Git branches.');
  process.exit(localBranches.status ?? 1);
}
if (!localBranches.stdout.split(/\\r?\\n/).includes(branch)) {
  console.error(`Branch "${branch}" is not available locally. Create or fetch it first.`);
  process.exit(1);
}

const switched = run('git', ['switch', branch], { stdio: 'inherit' });
if (switched.status !== 0) process.exit(switched.status ?? 1);

// The dev server imports `/wasm/keypair_generator_wasm.js` for the Rust side of the comparison —
// without it the page says "backend missing" before the first word is typed.
if (!existsSync(join(root, 'public', 'wasm', 'keypair_generator_wasm.js'))) {
  const built = run(process.execPath, [join(root, 'scripts', 'build-wasm.mjs')], { stdio: 'inherit' });
  if (built.status !== 0) process.exit(built.status ?? 1);
}

// `with-backend.mjs` owns the switch (and the guard for a missing Zeta module).
const devServer = run(
  process.execPath,
  [join(root, 'scripts', 'with-backend.mjs'), backend, 'node_modules/vite/bin/vite.js', ...process.argv.slice(4)],
  { stdio: 'inherit', env: { ...process.env, VITE_SITE_ORIGIN: origins[channel] } },
);
process.exitCode = devServer.status ?? 1;
