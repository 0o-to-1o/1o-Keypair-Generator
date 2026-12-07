// Checks the word-index / checksum entry points of the Zeta unit (`src/indices_check.z`).
//
// The point of these functions is that they need **no wordlist**: entropy goes in, 11-bit indices
// come out, and the host maps them to words with whatever list it holds — English, Japanese or a
// user's own file. So the test has two independent halves:
//
//   * the indices are recomputed here from `node:crypto` (SHA-256 + bit packing) — an oracle that
//     shares nothing with the Zeta code, and
//   * those indices are mapped to words with `core-rust/data/english.txt` and compared against the
//     official BIP-39 phrases, which proves the interchange format (index ↔ word) that the app needs.
//
// Usage: node core-zeta/compare/indices.mjs [--no-build]

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..');
const BUILD_DIR = process.env.ZETA_BUILD_DIR ?? '/tmp/1o-keypair-generator-zeta';
const BIN = `${BUILD_DIR}/indices_check`;
const DISTRO = process.env.WSL_DISTRO ?? 'archlinux';
const USE_WSL = process.platform === 'win32';
const NO_BUILD = process.argv.includes('--no-build');

// Official BIP-39 vectors: entropy hex and the phrase it must produce with the English list.
// The hex strings also appear in `src/indices_check.z` — that duplication is the test.
const VECTORS = [
  {
    entropy: '00000000000000000000000000000000',
    phrase: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
  },
  {
    entropy: '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
    phrase: 'legal winner thank year wave sausage worth useful legal winner thank yellow',
  },
  {
    entropy: '80808080808080808080808080808080',
    phrase: 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
  },
  {
    entropy: 'ffffffffffffffffffffffffffffffff',
    phrase: 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong',
  },
  {
    entropy: '0000000000000000000000000000000000000000000000000000000000000000',
    phrase:
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ' +
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art',
  },
];

function fail(message) {
  console.error(`\nError: ${message}`);
  process.exit(2);
}

function linuxPath(value) {
  return value.replace(/^([A-Za-z]):/, (_, drive) => `/mnt/${drive.toLowerCase()}`).replace(/\\/g, '/');
}

function runLinux(args) {
  const command = USE_WSL
    ? [
        'wsl',
        [
          '-d',
          DISTRO,
          '--',
          'env',
          `ZETA_BUILD_DIR=${BUILD_DIR}`,
          ...args.map(arg => (/^[A-Za-z]:[\\/]/.test(arg) ? linuxPath(arg) : arg)),
        ],
      ]
    : [args[0], args.slice(1)];
  const result = spawnSync(command[0], command[1], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ZETA_BUILD_DIR: BUILD_DIR },
  });
  if (result.error) fail(`${USE_WSL ? 'WSL' : 'Linux'} command failed: ${result.error.message}`);
  return result;
}

/** The expected indices — SHA-256(entropy), first ENT/32 bits appended, cut into 11-bit groups. */
function expectedIndices(entropyHex) {
  const entropy = Buffer.from(entropyHex, 'hex');
  const digest = createHash('sha256').update(entropy).digest();
  const checksumBits = entropy.length / 4;
  const bits = [];
  for (const byte of entropy) for (let k = 7; k >= 0; k--) bits.push((byte >> k) & 1);
  for (const byte of digest) for (let k = 7; k >= 0; k--) bits.push((byte >> k) & 1);
  const all = bits.slice(0, entropy.length * 8 + checksumBits);
  const indices = [];
  for (let offset = 0; offset + 11 <= all.length; offset += 11) {
    indices.push(all.slice(offset, offset + 11).reduce((acc, bit) => (acc << 1) | bit, 0));
  }
  return indices;
}

if (!NO_BUILD) {
  const build = runLinux(['bash', resolve(HERE, 'build-timing.sh'), 'indices_check']);
  process.stdout.write(build.stdout ?? '');
  if (build.status !== 0) {
    process.stderr.write(build.stderr ?? '');
    fail(`indices build failed (exit ${build.status})`);
  }
}

const words = readFileSync(resolve(REPO, 'core-rust', 'data', 'english.txt'), 'utf8')
  .split('\n')
  .map(word => word.trim())
  .filter(Boolean);
if (words.length !== 2048) fail(`english.txt has ${words.length} words`);

let failures = 0;

// Same verdict, two sources: the native program (`indices_check`) or the built module
// (`public/zeta/keypair_generator.wasm`), which is what the browser actually loads.
if (process.argv.includes('--wasm')) {
  const modulePath = resolve(REPO, 'public', 'zeta', 'keypair_generator.wasm');
  let module;
  try {
    module = new WebAssembly.Module(readFileSync(modulePath));
  } catch {
    fail(`no module at ${modulePath} — build it with: npm run zeta:wasm`);
  }
  const imports = {};
  for (const entry of WebAssembly.Module.imports(module)) {
    imports[entry.module] ??= {};
    imports[entry.module][entry.name] = () => {
      throw new Error(`the module called ${entry.module}.${entry.name}`);
    };
  }
  const exports = new WebAssembly.Instance(module, imports).exports;
  const call = (name, ...args) => Number(exports[name](...args.map(value => BigInt(value))));
  const memory = () => new Uint8Array(exports.memory.buffer);

  for (const vector of VECTORS) {
    const entropy = Buffer.from(vector.entropy, 'hex');
    const expected = expectedIndices(vector.entropy);
    const words_ = expected.length;

    call('zeta_arena_reset');
    const entPtr = call('runtime_malloc', entropy.length);
    const outPtr = call('runtime_malloc', 48);
    memory().set(entropy, entPtr);
    const status = call('mz_bip39_entropy_to_indices', entPtr, entropy.length, outPtr);
    const bytes = memory();
    const actual = Array.from({ length: words_ }, (_, i) => (bytes[outPtr + 2 * i] << 8) | bytes[outPtr + 2 * i + 1]);
    memory().fill(0, entPtr, entPtr + entropy.length);

    const phrase = actual.map(index => words[index]).join(' ');
    const indicesOk = status === 0 && actual.every((value, i) => value === expected[i]);
    const phraseOk = phrase === vector.phrase;

    // The same list again, through the checksum entry point, then with one bit flipped.
    const idxPtr = call('runtime_malloc', 2 * words_);
    const buf = memory();
    actual.forEach((index, i) => {
      buf[idxPtr + 2 * i] = (index >> 8) & 0xff;
      buf[idxPtr + 2 * i + 1] = index & 0xff;
    });
    const verdict = call('mz_bip39_check_indices', idxPtr, words_);
    memory()[idxPtr + 1] ^= 1;
    const flipped = call('mz_bip39_check_indices', idxPtr, words_);
    const verdictsOk = verdict === 0 && flipped === 3;

    if (!indicesOk) failures++;
    if (!phraseOk) failures++;
    if (!verdictsOk) failures++;

    console.log(
      `  ${indicesOk && phraseOk && verdictsOk ? 'ok  ' : 'FAIL'} ${entropy.length * 8} bit → ${words_} words` +
        ` · checksum ${verdict === 0 ? 'accepted' : `rejected (${verdict})`}` +
        ` · one flipped bit ${flipped === 3 ? 'rejected' : `accepted (${flipped})`}`,
    );
    if (!indicesOk) {
      console.log(`        indices module ${actual.join(',')}`);
      console.log(`        indices oracle ${expected.join(',')}`);
    }
    if (!phraseOk) {
      console.log(`        phrase module ${phrase}`);
      console.log(`        phrase oracle ${vector.phrase}`);
    }
  }

  if (failures) fail(`${failures} check(s) failed`);
  console.log(
    `\n[zeta] ${VECTORS.length} vector(s) through the built module: indices match the oracle, the ` +
      'phrases match the spec, and a single flipped bit breaks the checksum.',
  );
  process.exit(0);
}

const run = runLinux([BIN]);
if (run.status !== 0) {
  process.stderr.write(run.stderr ?? '');
  fail(`indices_check exited with ${run.status} — build it first`);
}

const numbers = run.stdout
  .split('\n')
  .map(line => line.trim())
  .filter(Boolean)
  .map(Number);
if (numbers.some(Number.isNaN)) fail('the program printed something that is not a number');

// Per case: ent_len, word_count, status, 24 index slots, checksum verdict, flipped verdict.
const STRIDE = 3 + 24 + 2;
let offset = 0;

for (const vector of VECTORS) {
  const entLen = numbers[offset];
  const wordCount = numbers[offset + 1];
  const status = numbers[offset + 2];
  const actual = numbers.slice(offset + 3, offset + 3 + 24).slice(0, wordCount);
  const verdict = numbers[offset + 3 + 24];
  const flipped = numbers[offset + 3 + 24 + 1];
  offset += STRIDE;

  const expected = expectedIndices(vector.entropy);
  const phrase = actual.map(index => words[index]).join(' ');
  const indicesOk = actual.length === expected.length && actual.every((value, i) => value === expected[i]);
  const phraseOk = phrase === vector.phrase;
  const verdictsOk = verdict === 0 && flipped === 3;
  const lengthOk = entLen === vector.entropy.length / 2 && wordCount === expected.length;

  if (!indicesOk) failures++;
  if (!phraseOk) failures++;
  if (!verdictsOk) failures++;
  if (!lengthOk) failures++;

  const bits = vector.entropy.length * 4;
  console.log(
    `  ${indicesOk && phraseOk && verdictsOk && lengthOk ? 'ok  ' : 'FAIL'} ${bits} bit → ${wordCount} words` +
      ` · checksum ${verdict === 0 ? 'accepted' : `rejected (${verdict})`}` +
      ` · one flipped bit ${flipped === 3 ? 'rejected' : `accepted (${flipped})`}`,
  );
  if (!indicesOk) {
    console.log(`        indices Zeta   ${actual.join(',')}`);
    console.log(`        indices oracle ${expected.join(',')}`);
  }
  if (!phraseOk) {
    console.log(`        phrase Zeta   ${phrase}`);
    console.log(`        phrase oracle ${vector.phrase}`);
  }
}

if (offset !== numbers.length) fail(`trailing output: parsed ${offset} of ${numbers.length} numbers`);
if (failures) fail(`${failures} check(s) failed`);
console.log(
  `\n[zeta] ${VECTORS.length} vector(s): indices match the oracle, the phrases match the spec, ` +
    'and a single flipped bit breaks the checksum — without a wordlist in the module.',
);
