// The BRC-42 / BRC-29 payment key, derived by the **built** Zeta module.
//
// `mz_ecdh` is the entry point that turns a seed and a path into the shared secret, the tweak and the
// payment key. Every corpus case that records an `expected.ecdh` block is checked field by field:
//
//   shared | tweak | ipk | iaddr | pubkey | address | caddr
//
// The invoice text is taken from the corpus (`expected.ecdh.invoice`) rather than composed here — the
// BRC-29 wording is policy and lives in the host, exactly as the module expects.
//
// Usage: node core-zeta/compare/ecdh.mjs      (build first: npm run zeta:wasm)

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
  7: 'output buffer too small',
  8: 'counterparty key is not a valid point',
  90: 'not implemented',
};

const FIELDS = [
  ['shared', 'sharedSecret'],
  ['tweak', 'tweak'],
  ['ipk', 'identityPublicKey'],
  ['iaddr', 'identityAddress'],
  ['pubkey', 'publicKey'],
  ['address', 'address'],
  ['caddr', 'counterpartyAddress'],
];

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
  const snprintf = (bufPtrRaw, capPtrRaw, fmtPtrRaw, valueRaw) => {
    if (!memory) throw new Error('snprintf before the module was instantiated');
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

const call = (exports, name, ...args) => Number(exports[name](...args.map(value => BigInt(value))));

function ecdhRecord(exports, seedHex, path, counterpartyHex, invoice, net) {
  call(exports, 'zeta_arena_reset');
  const seedBytes = encoder.encode(seedHex);
  const pathBytes = encoder.encode(path);
  const invoiceBytes = encoder.encode(invoice);
  const cpBytes = new Uint8Array(33);
  for (let i = 0; i < 33; i++) cpBytes[i] = Number.parseInt(counterpartyHex.slice(2 * i, 2 * i + 2), 16);

  const seedPtr = call(exports, 'runtime_malloc', seedBytes.length);
  const pathPtr = call(exports, 'runtime_malloc', pathBytes.length);
  const cpPtr = call(exports, 'runtime_malloc', 33);
  const invPtr = call(exports, 'runtime_malloc', invoiceBytes.length);
  const outCap = 512;
  const outPtr = call(exports, 'runtime_malloc', outCap);
  const memory = new Uint8Array(exports.memory.buffer);
  memory.set(seedBytes, seedPtr);
  memory.set(pathBytes, pathPtr);
  memory.set(cpBytes, cpPtr);
  memory.set(invoiceBytes, invPtr);

  const status = call(
    exports,
    'mz_ecdh',
    seedPtr,
    seedBytes.length,
    pathPtr,
    pathBytes.length,
    cpPtr,
    invPtr,
    invoiceBytes.length,
    net,
    outPtr,
    outCap,
  );
  if (status !== 0) throw new Error(`${STATUS[status] ?? `status ${status}`} for ${path}`);
  let end = outPtr;
  while (end < outPtr + outCap && memory[end] !== 0) end++;
  const text = Buffer.from(memory.slice(outPtr, end)).toString('utf8');
  memory.fill(0, seedPtr, seedPtr + seedBytes.length);
  memory.fill(0, cpPtr, cpPtr + 33);
  memory.fill(0, outPtr, outPtr + outCap);

  const record = {};
  for (const line of text.split('\n')) {
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq < 1) throw new Error(`unparsable line in the record: ${line.slice(0, 12)}…`);
    record[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return record;
}

const exports = loadModule();
for (const name of ['mz_ecdh', 'runtime_malloc', 'zeta_arena_reset', 'memory']) {
  if (!(name in exports)) {
    console.error(`[zeta] the module does not export ${name} — rebuild with: npm run zeta:wasm`);
    process.exit(2);
  }
}

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8'));
let failed = 0;
let checked = 0;
for (const testCase of corpus.cases) {
  const expected = testCase.expected?.ecdh;
  const seedHex = testCase.expected?.seedHex;
  if (!expected || !seedHex) continue;
  checked++;
  const net = testCase.net === 'test' ? 1 : 0;

  let record;
  try {
    record = ecdhRecord(exports, seedHex, testCase.path, testCase.counterpartyPublicKey, expected.invoice, net);
  } catch (error) {
    failed++;
    console.log(`  FAIL  ${testCase.id}  ${error.message}`);
    continue;
  }

  const differences = FIELDS.filter(([key, field]) => record[key] !== expected[field]);
  if (differences.length === 0) {
    console.log(`  ok    ${testCase.id}  ${testCase.path}  ${record.address}`);
    continue;
  }
  failed++;
  for (const [key, field] of differences) {
    console.log(`  FAIL  ${testCase.id}  ${key}\n        expected ${expected[field]}\n        actual   ${record[key]}`);
  }
}

// A counterparty key that is not a compressed point must be a status code, never a derived address.
// `04…` is the uncompressed marker, which this entry point does not take.
try {
  ecdhRecord(exports, corpus.cases[0].expected.seedHex, corpus.cases[0].path, `04${'00'.repeat(32)}`, 'x/1', 0);
  failed++;
  console.log('  FAIL  an invalid counterparty key was accepted');
} catch {
  console.log('  ok    invalid counterparty key rejected');
}

if (failed) {
  console.error(`\n[zeta] ${failed} check(s) failed.`);
  process.exit(1);
}
console.log(`\n[zeta] ${checked} case(s): the built module derives every recorded payment key itself.`);
