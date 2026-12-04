// Builds the browser transport: `wasm/` → `public/wasm/`.
//
// Two things this script does that a bare `cargo build` does not:
//
// 1. `secp256k1-sys` compiles C for wasm32 and its bundled sysroot only declares
//    `memset`/`memcpy`/`memcmp` — `memmove` is missing, so the linker stops with
//    "undefined symbol: memmove". A one-line header fixes that; it is written to the temp
//    directory because `cc-rs` splits `CFLAGS_*` on spaces, so the path must not contain any.
// 2. `getrandom` 0.4 selects the `crypto.getRandomValues` backend from the `wasm_js` feature
//    alone. (Up to 0.3 this needed `--cfg getrandom_backend="wasm_js"` as well — that flag is
//    gone, and with it the risk of the cfg also hitting a *different* getrandom version.)
//
// Output: `public/wasm/keypair_generator_wasm.js` (ES module, `--target web`) plus the `.wasm`
// beside it. The UI loads them at runtime, so nothing about the WASM goes through the bundler.

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const OUT_DIR = join(ROOT, 'public', 'wasm');
const PROFILE = process.argv.includes('--dev') ? 'debug' : 'release';
const WASM_NAME = 'keypair_generator_wasm';

function run(command, args, options = {}) {
  const started = Date.now();
  // No shell: the repository path contains a space, and a shell would split the arguments.
  const executable = process.platform === 'win32' ? `${command}.exe` : command;
  execFileSync(executable, args, {
    cwd: ROOT,
    stdio: 'inherit',
    ...options,
  });
  console.log(`[wasm] ${command} ${args.slice(0, 2).join(' ')} … ${Date.now() - started} ms`);
}

/** The version `cargo` resolved for the `wasm-bindgen` **crate** — the one the CLI must match. */
function readWasmBindgenVersion() {
  const lock = readFileSync(join(ROOT, 'Cargo.lock'), 'utf8');
  const block = lock.split('[[package]]').find(part => /^name = "wasm-bindgen"$/m.test(part));
  const match = block?.match(/^version = "([^"]+)"$/m);
  if (!match) throw new Error('no wasm-bindgen in Cargo.lock — run cargo build first');
  return match[1];
}

/** The installed CLI's version, or `null` when there is no `wasm-bindgen` on `PATH`. */
function wasmBindgenCliVersion() {
  try {
    const executable = process.platform === 'win32' ? 'wasm-bindgen.exe' : 'wasm-bindgen';
    return execFileSync(executable, ['--version'], { encoding: 'utf8' }).trim().split(/\s+/).pop();
  } catch {
    console.error('[wasm] no wasm-bindgen on PATH — install it with:');
    console.error('[wasm]   cargo install wasm-bindgen-cli --locked');
    process.exit(1);
  }
}

// --- 1. the memmove declaration -------------------------------------------------------------
const shimDir = mkdtempSync(join(tmpdir(), 'kg-wasm-'));
const shim = join(shimDir, 'memmove.h');
writeFileSync(shim, '#include <string.h>\nvoid *memmove(void *dst, const void *src, size_t n);\n');

// --- 2. build -------------------------------------------------------------------------------
const cargo = ['build', '-p', 'keypair-generator-wasm', '--target', 'wasm32-unknown-unknown'];
if (PROFILE === 'release') cargo.push('--release');

const env = {
  ...process.env,
  CFLAGS_wasm32_unknown_unknown: [process.env.CFLAGS_wasm32_unknown_unknown, `-include ${shim}`]
    .filter(Boolean)
    .join(' '),
};

try {
  run('cargo', cargo, { env });
} finally {
  rmSync(shimDir, { recursive: true, force: true });
}

// --- 3. bindgen -----------------------------------------------------------------------------
// The CLI and the crate must be the **same** version: the CLI refuses a `.wasm` whose bindgen
// schema differs, and the message it prints names two numbers without saying which one to change.
// Lockfiles are deliberately not committed here, so a fresh `cargo build` on another machine
// resolves the newest crate while the installed CLI keeps whatever was installed back then
// (measured 2026-11-18: the Pi resolved 0.2.130 against an 0.2.129 CLI). Check before linking.
const resolved = readWasmBindgenVersion();
const cli = wasmBindgenCliVersion();
if (resolved !== cli) {
  console.error(
    `[wasm] wasm-bindgen mismatch: the crate resolved to ${resolved}, the CLI is ${cli}.\n` +
      `[wasm] the CLI refuses a module whose bindgen schema differs. Fix it with:\n` +
      `[wasm]   cargo install wasm-bindgen-cli --version ${resolved} --locked`,
  );
  process.exit(1);
}

const built = join(ROOT, 'target', 'wasm32-unknown-unknown', PROFILE, `${WASM_NAME}.wasm`);
mkdirSync(OUT_DIR, { recursive: true });
run('wasm-bindgen', ['--target', 'web', '--out-dir', OUT_DIR, '--out-name', WASM_NAME, built]);

const wasm = join(OUT_DIR, `${WASM_NAME}_bg.wasm`);
console.log(`[wasm] ok — ${relative(ROOT, wasm)} ${(statSync(wasm).size / 1024).toFixed(1)} kB (${PROFILE})`);
