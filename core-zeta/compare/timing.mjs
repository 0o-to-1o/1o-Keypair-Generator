// Runs the scalar-multiplication timing harness (`src/timing.z`) and reports the spread per path.
//
//   node core-zeta/compare/timing.mjs              # build + measure
//   node core-zeta/compare/timing.mjs --no-build   # reuse the binary in ZETA_BUILD_DIR
//   TIMING_RUNS=5 node core-zeta/compare/timing.mjs
//
// On Windows the build and the binary run in WSL (`WSL_DISTRO`, default `archlinux`), exactly as the
// parity test does it. Linux runs both natively.
//
// Protocol (see the header of `src/timing.z` for the why):
//
//   * the harness measures nanoseconds, interleaves the cases within a round, warms up once and keeps
//     the minimum per case;
//   * this runner repeats the whole binary (`TIMING_RUNS`, default 3) and keeps the **minimum per case
//     across runs** — noise only ever adds time;
//   * on Linux/WSL it pins the process with `taskset -c <cpu>` (`TIMING_CPU`, default the last CPU) so
//     a scheduler migration does not land on a single case.
//
// What the numbers mean: seven paths, the same `N_CASES` scalars per path. A spread near 0 says the
// time does not depend on the scalar beyond what one machine can see; a wide spread is the leak the
// README describes — measured, not asserted.
import { spawnSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const BUILD_DIR = process.env.ZETA_BUILD_DIR ?? '/tmp/1o-keypair-generator-zeta';
const BIN = `${BUILD_DIR}/timing`;
const DISTRO = process.env.WSL_DISTRO ?? 'archlinux';
const USE_WSL = process.platform === 'win32';
const NO_BUILD = process.argv.includes('--no-build');
const RUNS = Number(process.env.TIMING_RUNS ?? 3);

function fail(message) {
  console.error(`\nError: ${message}`);
  process.exit(2);
}

if (!Number.isInteger(RUNS) || RUNS < 1) fail('TIMING_RUNS must be a positive integer');

function linuxPath(value) {
  return value.replace(/^([A-Za-z]):/, (_, drive) => `/mnt/${drive.toLowerCase()}`).replace(/\\/g, '/');
}

// The Windows CPU count is not the WSL one (WSL often sees one fewer), and `taskset -c N` with an
// out-of-range N fails the run with EINVAL. So the CPU is discovered where the binary actually runs:
// highest index first, falling back to "no pinning" if `taskset` is unavailable or refuses.
function pickCpu() {
  if (process.env.TIMING_CPU) return process.env.TIMING_CPU;
  const probe = spawnSync(
    USE_WSL ? 'wsl' : 'bash',
    USE_WSL ? ['-d', DISTRO, '--', 'bash', '-lc', 'nproc'] : ['-lc', 'nproc'],
    { encoding: 'utf8' },
  );
  const count = Number((probe.stdout ?? '').trim());
  if (!Number.isInteger(count) || count < 1) return null;
  return String(count - 1);
}

const CPU = pickCpu();

const PATHS = [
  'pt_mul_g_tbl (precomputed table, BIP-32)',
  'pj_mul_g (double-and-add)',
  'pj_mul(k, G) (GLV, ECDH/BRC-42)',
  'pj_mul_naive(k, P) (no GLV)',
  'ecdh_point (shared secret)',
  'brc42_derive_pub (one scan row)',
  'brc42_derive_priv (spending side)',
  'pj_mul_ct (constant op count)',
  'pj_mul_g_ct (constant op count, G)',
];

/** `taskset` is available on Linux/WSL; without it the run still works, just less stable. */
function pinned(args) {
  if (CPU === null) return [args[0], args.slice(1)];
  const probe = spawnSync('taskset', ['-c', CPU, 'true'], { encoding: 'utf8' });
  return probe.status === 0 ? ['taskset', ['-c', CPU, ...args]] : [args[0], args.slice(1)];
}

function runLinux(args, extraEnv = {}) {
  const local = args.map(arg => (/^[A-Za-z]:[\\/]/.test(arg) ? linuxPath(arg) : arg));
  const [bin, binArgs] = pinned(local);
  const envArgs = Object.entries({ ZETA_BUILD_DIR: BUILD_DIR, ...extraEnv }).map(([key, value]) => `${key}=${value}`);
  const command = USE_WSL ? ['wsl', ['-d', DISTRO, '--', 'env', ...envArgs, bin, ...binArgs]] : [bin, binArgs];
  const result = spawnSync(command[0], command[1], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ZETA_BUILD_DIR: BUILD_DIR, ...extraEnv },
  });
  if (result.error) fail(`${USE_WSL ? 'WSL' : 'Linux'} command failed: ${result.error.message}`);
  return result;
}

if (!NO_BUILD) {
  const build = runLinux(['bash', resolve(HERE, 'build-timing.sh'), 'timing']);
  process.stdout.write(build.stdout ?? '');
  if (build.status !== 0) {
    process.stderr.write(build.stderr ?? '');
    fail(`timing build failed (exit ${build.status})`);
  }
}

function readNumbers(result) {
  if (result.status !== 0) fail(`timing runner exited with ${result.status} — build it first`);
  const numbers = (result.stdout ?? '')
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
    .map(Number);
  if (numbers.some(Number.isNaN)) fail('the harness printed something that is not a number');
  return numbers;
}

const first = readNumbers(runLinux([BIN], {}));
const cases = first[0];
const iterations = first[1];

/**
 * One path per process: the translated code allocates per aggregate return and never frees it, so
 * running every path in a single process is what hit the OOM killer. `TIMING_ONLY` is read by the
 * harness (`timing_only()` in `toolchain/zenith_runtime.c`).
 */
function measurePath(index) {
  const result = runLinux([BIN], { TIMING_ONLY: String(index) });
  const numbers = readNumbers(result);
  if (numbers.length !== cases + 2) {
    fail(`path ${index} printed ${numbers.length} numbers, expected ${cases + 2}`);
  }
  return numbers.slice(2);
}

// Repeat each path and keep the per-case minimum: a sustained hiccup (another process, the allocator, a
// clock jump) survives the harness's own min-of-rounds, and it is what turned a 2 ms case into 12 ms in
// earlier runs — at a different index each time.
const blocks = PATHS.map(() => null);
for (let run = 0; run < RUNS; run++) {
  for (let index = 0; index < PATHS.length; index++) {
    const block = measurePath(index);
    blocks[index] = blocks[index] === null ? block : blocks[index].map((value, i) => Math.min(value, block[i]));
  }
}

const quantile = (sorted, q) => {
  if (!sorted.length) return 0;
  const pos = (sorted.length - 1) * q;
  const lower = Math.floor(pos);
  const upper = Math.ceil(pos);
  if (lower === upper) return sorted[lower];
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (pos - lower);
};
const fmt = value => value.toFixed(1).padStart(9);

console.log(`\n${cases} scalars × ${iterations} multiplications, ${RUNS} runs (per-case minimum), cpu ${CPU}\n`);
console.log(
  `${'path'.padEnd(40)} ${'min/op'.padStart(9)} ${'med/op'.padStart(9)} ${'IQR/op'.padStart(9)} ${'spread'.padStart(8)}`,
);
console.log('-'.repeat(82));

const rows = [];
for (const [index, name] of PATHS.entries()) {
  const block = blocks[index].map(total => total / iterations / 1000);
  const sorted = [...block].sort((a, b) => a - b);
  const min = sorted[0];
  const max = sorted[sorted.length - 1];
  const med = quantile(sorted, 0.5);
  const iqr = quantile(sorted, 0.75) - quantile(sorted, 0.25);
  const spread = min > 0 ? ((max - min) / min) * 100 : 0;
  rows.push({ name, block, min, med, max, iqr, spread });
  console.log(`${name.padEnd(40)} ${fmt(min)} ${fmt(med)} ${fmt(iqr)} ${(spread.toFixed(1) + '%').padStart(8)}`);
}

console.log(
  '\nµs per call. "spread" = (max−min)/min across the scalars, "IQR" = inter-quartile range. A flat row ' +
    'means this harness cannot see a dependency; it does not prove constant time.',
);

// One aggregate hides whether a row is a trend or a single pathological scalar — which decides what to
// fix. The **indices** matter: the same cases slow in a second run means the dependency is on the
// scalar; a moving set means machine noise.
for (const row of rows) {
  const ranked = row.block.map((value, index) => ({ value, index }));
  const fastest = ranked
    .slice()
    .sort((a, b) => a.value - b.value)
    .slice(0, 3)
    .map(entry => `#${entry.index} ${entry.value.toFixed(0)}`);
  const slowest = ranked
    .slice()
    .sort((a, b) => b.value - a.value)
    .slice(0, 3)
    .map(entry => `#${entry.index} ${entry.value.toFixed(0)}`);
  console.log(`  ${row.name}\n    fastest: ${fastest.join(', ')} µs · slowest: ${slowest.join(', ')} µs`);
}

const worst = rows.reduce((a, b) => (a.spread > b.spread ? a : b));
console.log(
  `\nWidest spread: ${worst.name} — ${worst.spread.toFixed(1)}% (${worst.min.toFixed(1)} … ${worst.max.toFixed(1)} µs)`,
);

if (process.env.GITHUB_STEP_SUMMARY) {
  const lines = rows.map(
    row =>
      `| ${row.name} | ${row.min.toFixed(1)} | ${row.med.toFixed(1)} | ${row.iqr.toFixed(1)} | ${row.spread.toFixed(1)}% |`,
  );
  appendFileSync(
    process.env.GITHUB_STEP_SUMMARY,
    `### Scalar multiplication timing (${cases} scalars × ${iterations}, ${RUNS} runs)\n\n| path | min µs | med µs | IQR µs | spread |\n| --- | --- | --- | --- | --- |\n${lines.join('\n')}\n`,
  );
}
