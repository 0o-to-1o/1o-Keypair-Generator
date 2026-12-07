// Checks the **built** Zeta module against the frozen corpus: `public/zeta/keypair_generator.wasm`
// is instantiated here exactly as the browser does it, and every case of
// `core-zeta/compare/chain-cases.json` must produce its recorded `seedHex`.
//
// This is the test the browser cannot give us: no UI, no Vite, one node process. It fails on a stale
// module, a wrong ABI, a renamed export or a seed that only *looks* right.
//
// Usage: node scripts/check-zeta-wasm.mjs        (build first: npm run zeta:wasm)

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const MODULE = join(ROOT, 'public', 'zeta', 'keypair_generator.wasm');
const CORPUS = join(ROOT, 'core-zeta', 'compare', 'chain-cases.json');

const STATUS = {
  0: 'ok',
  1: 'phrase empty',
  2: 'argument range',
  90: 'not implemented',
};

/** `MZ_ARGUMENT_RANGE` on a phrase the caller thinks is fine must fail loudly, not silently. */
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
  const imports = {};
  for (const entry of WebAssembly.Module.imports(module)) {
    const namespace = (imports[entry.module] ??= {});
    if (entry.kind === 'function') {
      namespace[entry.name] = () => {
        throw new Error(`the module called ${entry.module}.${entry.name}`);
      };
    }
  }
  const instance = new WebAssembly.Instance(module, imports);
  return instance.exports;
}

// The module is linked straight from LLVM IR (`wasm-ld`, no bindings layer), so its exports take and
// return `i64` — which JavaScript sees as `BigInt`, never as `Number`. Passing 93 bytes of phrase
// length as a Number throws `Cannot convert 93 to a BigInt`; the pointers come back as BigInt.
const call = (exports, name, ...args) => Number(exports[name](...args.map(value => BigInt(value))));

function seed(exports, phrase, passphrase) {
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
  if (status !== 0) {
    throw new Error(`${STATUS[status] ?? `status ${status}`} for "${phrase.slice(0, 24)}…"`);
  }
  const out = memory.slice(outPtr, outPtr + 64);
  memory.fill(0, phrasePtr, phrasePtr + phraseBytes.length);
  memory.fill(0, passPtr, passPtr + Math.max(passBytes.length, 1));
  memory.fill(0, outPtr, outPtr + 64);
  return Buffer.from(out).toString('hex');
}

const exports = loadModule();
for (const name of ['mz_bip39_seed', 'runtime_malloc', 'zeta_arena_reset', 'memory']) {
  if (!(name in exports)) {
    console.error(`[zeta] the module does not export ${name}`);
    process.exit(2);
  }
}

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8'));
let failed = 0;
for (const testCase of corpus.cases) {
  const expected = testCase.expected?.seedHex;
  if (!expected) continue;
  const actual = seed(exports, testCase.mnemonic, testCase.passphrase ?? '');
  const passBytes = encoder.encode((testCase.passphrase ?? '').normalize('NFKD')).length;
  if (actual === expected) {
    console.log(`  ok    ${testCase.id}  ${passBytes} passphrase byte(s)`);
  } else {
    failed++;
    console.log(`  FAIL  ${testCase.id}  ${passBytes} passphrase byte(s)`);
    console.log(`        expected ${expected}`);
    console.log(`        actual   ${actual}`);
  }
}

// An empty phrase must be an error code, not a zero seed that looks like a result.
const emptyStatus = call(exports, 'mz_bip39_seed', 0, 0, 0, 0, 0);
if (emptyStatus === 0) {
  failed++;
  console.log('  FAIL  an empty phrase was accepted');
} else {
  console.log(`  ok    empty phrase rejected (${STATUS[emptyStatus] ?? emptyStatus})`);
}

if (failed) {
  console.error(`\n[zeta] ${failed} check(s) failed.`);
  process.exit(1);
}
console.log(`\n[zeta] ${corpus.cases.length} case(s): the built module reproduces every frozen seed.`);
