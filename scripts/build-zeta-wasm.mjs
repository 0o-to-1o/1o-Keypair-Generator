// Builds the Zeta BIP-39 module: `core-zeta/` → `public/zeta/keypair_generator.wasm`.
//
// The Zeta sources are a **separate translation unit** built by the pinned compiler in
// `core-zeta/toolchain/`, not by `cargo` — so this script is the one place that knows how to reach
// it. On Windows the compiler is a Linux x86_64 binary: the build then runs in WSL, in the
// distribution named by `WSL_DISTRO` (default `archlinux`, the one the parity test uses).
//
// Output is a build artefact and is git-ignored, like `public/wasm/`. Only the seed step is exported;
// see `core-zeta/src/entry.z` for the ABI and `core-zeta/README.md` for why that is all.
//
// Usage: node scripts/build-zeta-wasm.mjs
//        WSL_DISTRO=ubuntu node scripts/build-zeta-wasm.mjs

import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const BUILD_DIR = join(ROOT, 'core-zeta', 'build');
const BUILT = join(BUILD_DIR, 'keypair_generator.wasm');
const OUT_DIR = join(ROOT, 'public', 'zeta');
const OUT = join(OUT_DIR, 'keypair_generator.wasm');

/** A path as the Linux side sees it (`Y:\a\b` → `/mnt/y/a/b`). */
function linuxPath(value) {
  return value.replace(/^([A-Za-z]):/, (_, drive) => `/mnt/${drive.toLowerCase()}`).replace(/\\/g, '/');
}

const isWindows = process.platform === 'win32';
const distro = process.env.WSL_DISTRO ?? 'archlinux';
const script = linuxPath(join(ROOT, 'core-zeta', 'build.sh'));

console.log(`[zeta] building ${isWindows ? `in WSL (${distro})` : 'natively'} …`);
const started = Date.now();

const command = isWindows ? 'wsl' : 'bash';
const args = isWindows ? ['-d', distro, '--', 'bash', script] : [script];

try {
  // The Zeta build prints its own unit size and export list; keep it visible.
  execFileSync(command, args, { stdio: 'inherit', cwd: ROOT });
} catch (error) {
  console.error(`[zeta] build failed (${error.status ?? error.message}).`);
  if (isWindows) {
    console.error(
      `[zeta] WSL needs the pinned toolchain: LLVM 21 (llc, wasm-ld), a C compiler and zstd/zlib.\n` +
        `[zeta] Set WSL_DISTRO if the distribution is not "${distro}".`,
    );
  }
  process.exit(error.status ?? 1);
}

mkdirSync(OUT_DIR, { recursive: true });
copyFileSync(BUILT, OUT);
console.log(
  `[zeta] ok — public/zeta/keypair_generator.wasm ` +
    `${(statSync(OUT).size / 1024).toFixed(1)} kB (${Date.now() - started} ms)`,
);
