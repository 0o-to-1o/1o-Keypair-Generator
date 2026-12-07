// Checks that the **built** module derives public keys itself — phrase → seed → child key all
// inside Zeta, no Rust in the loop.
//
// Two assertions per case of `chain-cases.json`:
//   1. `mz_bip39_seed` still returns the frozen seed (plumbing unchanged);
//   2. `mz_derive_pubkey(seed, path)` returns the corpus' `expected.bip32.publicKey`.
//
// The second one is the point: the path is parsed and walked in Zeta (`root_from_seed`,
// `ckdpriv_child`, `pt_mul_g_tbl`), and the expected value is the same one the native parity
// comparator accepts, so a passing run means the browser gets the key from Zeta rather than from a
// second implementation.
//
// Usage: node core-zeta/compare/derive.mjs        (build first: npm run zeta:wasm)

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const MODULE = join(ROOT, 'public', 'zeta', 'keypair_generator.wasm');
const CORPUS = join(HERE, 'chain-cases.json');

const STATUS = {
  0: 'ok',
  1: 'phrase empty',
  2: 'argument range',
  4: 'path segment is not a number',
  5: 'derivation failed',
  6: 'seed is not whole hex',
  90: 'not implemented',
};

const encoder = new TextEncoder();

function loadModule() {
  let bytes;
  try {
    bytes = readFileSync(MODULE);
  } catch {
    console.error(`[zeta] no module at ${MODULE} — build it with: npm run zeta:wasm`);
    process.exit(2);
  }
  const module = new WebAssembly.Module(bytes);
  let memory = null;
  // The module links `env.snprintf` (the vendored `text_in` uses it). Only `%c`, `%d`/`%ld` and
  // `%0Nx` are reachable; everything else must fail loudly instead of writing garbage.
  const snprintf = (bufPtrRaw, capPtrRaw, fmtPtrRaw, valueRaw) => {
    if (!memory) throw new Error('snprintf before the module was instantiated');
    // The import is declared `i64` on every parameter (the ABI in `entry.z` is i64 end to end), so
    // JavaScript receives BigInt and has to narrow before touching the memory view.
    const bufPtr = Number(bufPtrRaw);
    const capPtr = Number(capPtrRaw);
    const fmtPtr = Number(fmtPtrRaw);
    const value = Number(valueRaw);
    const view = new Uint8Array(memory.buffer);
    let cursor = fmtPtr;
    let out = bufPtr;
    const putc = code => {
      if (capPtr - (out - bufPtr) > 1) view[out++] = code & 0xff;
    };
    while (view[cursor] !== 0) {
      const code = view[cursor++];
      if (code !== 0x25) {
        putc(code);
        continue;
      }
      let zero = false;
      if (view[cursor] === 0x30) {
        zero = true;
        cursor++;
      }
      let width = 0;
      while (view[cursor] >= 0x30 && view[cursor] <= 0x39) width = width * 10 + (view[cursor++] - 0x30);
      let kind = view[cursor++];
      if (kind === 0x6c) kind = view[cursor++];
      if (kind === 0x63) putc(value);
      else if (kind === 0x64) for (const digit of String(value)) putc(digit.charCodeAt(0));
      else if (kind === 0x78) {
        const text = (value >>> 0).toString(16);
        for (const digit of zero ? text.padStart(width, '0') : text) putc(digit.charCodeAt(0));
      } else throw new Error(`the Zeta module asked snprintf for %${String.fromCharCode(kind)}`);
    }
    if (capPtr - (out - bufPtr) > 0) view[out] = 0;
    // The import returns `i64` as well — a Number here throws "Cannot convert 1 to a BigInt".
    return BigInt(out - bufPtr);
  };

  const imports = {};
  for (const entry of WebAssembly.Module.imports(module)) {
    const namespace = (imports[entry.module] ??= {});
    if (entry.kind === 'function') {
      if (entry.module === 'env' && entry.name === 'snprintf') {
        namespace[entry.name] = snprintf;
        continue;
      }
      namespace[entry.name] = () => {
        throw new Error(`the module called ${entry.module}.${entry.name}`);
      };
    }
  }
  const instance = new WebAssembly.Instance(module, imports);
  memory = instance.exports.memory;
  return instance.exports;
}

// Exports are `i64` end to end (raw `wasm-ld` link, no bindings) — hence BigInt in, Number out.
const call = (exports, name, ...args) => Number(exports[name](...args.map(value => BigInt(value))));

function seedOf(exports, phrase, passphrase) {
  call(exports, 'zeta_arena_reset');
  const phraseBytes = encoder.encode(phrase.normalize('NFKD').trim().toLowerCase().split(/\s+/u).join(' '));
  const passBytes = encoder.encode(passphrase.normalize('NFKD'));

  const phrasePtr = call(exports, 'runtime_malloc', phraseBytes.length);
  const passPtr = call(exports, 'runtime_malloc', Math.max(passBytes.length, 1));
  const outPtr = call(exports, 'runtime_malloc', 64);
  const memory = new Uint8Array(exports.memory.buffer);
  memory.set(phraseBytes, phrasePtr);
  memory.set(passBytes, passPtr);

  const status = call(exports, 'mz_bip39_seed', phrasePtr, phraseBytes.length, passPtr, passBytes.length, outPtr);
  if (status !== 0) throw new Error(`${STATUS[status] ?? `status ${status}`} while seeding "${phrase.slice(0, 24)}…"`);
  const seed = Buffer.from(memory.slice(outPtr, outPtr + 64)).toString('hex');
  memory.fill(0, phrasePtr, phrasePtr + phraseBytes.length);
  memory.fill(0, passPtr, passPtr + Math.max(passBytes.length, 1));
  memory.fill(0, outPtr, outPtr + 64);
  return seed;
}

function pubkeyOf(exports, seedHex, path) {
  call(exports, 'zeta_arena_reset');
  const seedBytes = encoder.encode(seedHex);
  const pathBytes = encoder.encode(path);
  const seedPtr = call(exports, 'runtime_malloc', seedBytes.length);
  const pathPtr = call(exports, 'runtime_malloc', pathBytes.length);
  const outPtr = call(exports, 'runtime_malloc', 33);
  const memory = new Uint8Array(exports.memory.buffer);
  memory.set(seedBytes, seedPtr);
  memory.set(pathBytes, pathPtr);

  const status = call(exports, 'mz_derive_pubkey', seedPtr, seedBytes.length, pathPtr, pathBytes.length, outPtr);
  if (status !== 0) throw new Error(`${STATUS[status] ?? `status ${status}`} for ${path}`);
  const key = Buffer.from(memory.slice(outPtr, outPtr + 33)).toString('hex');
  memory.fill(0, seedPtr, seedPtr + seedBytes.length);
  memory.fill(0, outPtr, outPtr + 33);
  return key;
}

const exports = loadModule();
for (const name of [
  'mz_bip39_seed',
  'mz_derive_pubkey',
  'mz_derive_key',
  'runtime_malloc',
  'zeta_arena_reset',
  'memory',
]) {
  if (!(name in exports)) {
    console.error(`[zeta] the module does not export ${name} — rebuild with: npm run zeta:wasm`);
    process.exit(2);
  }
}

/** The whole record `mz_derive_key` writes: one `key=value` line per field, NUL-terminated. */
function recordOf(exports, seedHex, path, net) {
  call(exports, 'zeta_arena_reset');
  const seedBytes = encoder.encode(seedHex);
  const pathBytes = encoder.encode(path);
  const seedPtr = call(exports, 'runtime_malloc', seedBytes.length);
  const pathPtr = call(exports, 'runtime_malloc', pathBytes.length);
  const outPtr = call(exports, 'runtime_malloc', 512);
  const memory = new Uint8Array(exports.memory.buffer);
  memory.set(seedBytes, seedPtr);
  memory.set(pathBytes, pathPtr);

  const status = call(exports, 'mz_derive_key', seedPtr, seedBytes.length, pathPtr, pathBytes.length, net, outPtr, 512);
  if (status !== 0) throw new Error(`${STATUS[status] ?? `status ${status}`} for ${path}`);
  let end = outPtr;
  while (memory[end] !== 0 && end < outPtr + 512) end++;
  const text = Buffer.from(memory.slice(outPtr, end)).toString('utf8');
  memory.fill(0, seedPtr, seedPtr + seedBytes.length);
  memory.fill(0, outPtr, outPtr + 512);

  const record = {};
  for (const line of text.split('\n')) {
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq < 1) throw new Error(`unparsable line in the record: ${line.slice(0, 12)}…`);
    record[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return record;
}

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8'));
let failed = 0;
let checked = 0;
const seen = new Set();
for (const testCase of corpus.cases) {
  const expectedKey = testCase.expected?.bip32;
  const expectedPubkey = expectedKey?.publicKey;
  const expectedSeed = testCase.expected?.seedHex;
  if (!expectedPubkey || !expectedSeed) continue;

  // Many cases share a path; each distinct (seed, path) pair needs one check, not seventeen.
  const key = `${expectedSeed}|${testCase.path}`;
  if (seen.has(key)) continue;
  seen.add(key);
  checked++;

  let seed;
  try {
    seed = seedOf(exports, testCase.mnemonic, testCase.passphrase ?? '');
  } catch (error) {
    failed++;
    console.log(`  FAIL  ${testCase.id}  seed: ${error.message}`);
    continue;
  }
  if (seed !== expectedSeed) {
    failed++;
    console.log(`  FAIL  ${testCase.id}  seed differs from the corpus`);
    continue;
  }

  let pubkey;
  try {
    pubkey = pubkeyOf(exports, seed, testCase.path);
  } catch (error) {
    failed++;
    console.log(`  FAIL  ${testCase.id}  ${testCase.path}: ${error.message}`);
    continue;
  }
  if (pubkey === expectedPubkey) {
    console.log(`  ok    ${testCase.id}  ${testCase.path}  ${pubkey.slice(0, 16)}…`);
  } else {
    failed++;
    console.log(`  FAIL  ${testCase.id}  ${testCase.path}`);
    console.log(`        expected ${expectedPubkey}`);
    console.log(`        actual   ${pubkey}`);
  }

  // The record: every field Rust reports for the same seed and path, produced by Zeta alone.
  let record;
  try {
    record = recordOf(exports, seed, testCase.path, testCase.net === 'test' ? 1 : 0);
  } catch (error) {
    failed++;
    console.log(`  FAIL  ${testCase.id}  record: ${error.message}`);
    continue;
  }
  const expectedFields = {
    xprv: expectedKey.xprv,
    xpub: expectedKey.xpub,
    address: expectedKey.address,
    publickey: expectedKey.publicKey,
    depth: expectedKey.depth === undefined ? undefined : String(expectedKey.depth),
    fpmaster: expectedKey.masterFingerprint,
  };
  const differences = Object.entries(expectedFields)
    .filter(([, want]) => want !== undefined)
    .filter(([name, want]) => record[name] !== want);
  if (differences.length) {
    failed++;
    for (const [name, want] of differences) {
      console.log(`  FAIL  ${testCase.id}  ${name}\n        expected ${want}\n        actual   ${record[name]}`);
    }
  } else {
    console.log(`  ok    ${testCase.id}  record: xprv, xpub, address, pubkey, depth, fingerprint`);
  }
}

// A path that is not a number must be a status code — a silent `m/0'/x` would derive *something*.
try {
  pubkeyOf(exports, corpus.cases[0].expected.seedHex, "m/0'/x");
  failed++;
  console.log('  FAIL  a non-numeric path segment was accepted');
} catch {
  console.log('  ok    non-numeric path segment rejected');
}

if (failed) {
  console.error(`\n[zeta] ${failed} check(s) failed.`);
  process.exit(1);
}
console.log(
  `\n[zeta] ${checked} distinct seed/path pair(s): the built module derives every corpus public key ` +
    'and the whole record (xprv, xpub, address, depth, fingerprint) itself.',
);
