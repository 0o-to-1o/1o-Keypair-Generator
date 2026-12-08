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
// The `scans` block uses the same reasoning one level up: `mz_ecdh_range` gets an invoice **template**
// (`{i}` for the row index) and must reproduce `scans[].expected.rows`, which `freeze-scan.mjs` froze
// from core-rust. That is the recovery listing — one payment address per suffix.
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
  9: 'the invoice template has no {i}',
  10: 'the row range leaves the non-hardened BIP32 indices',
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
for (const name of ['mz_ecdh', 'mz_ecdh_range', 'runtime_malloc', 'zeta_arena_reset', 'memory']) {
  if (!(name in exports)) {
    console.error(`[zeta] the module does not export ${name} — rebuild with: npm run zeta:wasm`);
    process.exit(2);
  }
}
/**
 * The invoice **template** the module substitutes into — built here exactly as the host builds it:
 * `compose_invoice`/`compose_raw_invoice` with the suffix left as `{i}`, then `with_extras` for the
 * optional random segment. Zeta substitutes, it never composes, so this is the caller's policy.
 */
function composeTemplate(scan) {
  const suffix = scan.suffixTemplate;
  const prefix = (scan.prefix ?? '').trim();
  let invoice;
  if ((scan.invoiceFormat ?? 'raw') === 'brc29') {
    const keyId = [prefix, suffix.trim()].filter(part => part !== '').join(' ');
    invoice = `${scan.securityLevel ?? 2}-${scan.protocolId ?? '3241645161d8'}-${keyId}`;
  } else if (prefix === '') {
    invoice = suffix.trim();
  } else {
    invoice = `${prefix}/${suffix.trim()}`;
  }
  const random = (scan.random ?? '').trim();
  return random === '' ? invoice : `${invoice}/${random}`;
}

/**
 * `true` when the suffix carries nothing but the index (`7`, `[7]`) — the same rule as
 * `suffix_is_index` in `core-rust/src/ecdh.rs`. Only then is the suffix the nonce itself, and only
 * then does the row's nonce address mean anything: the module always derives it, this decides
 * whether it is shown. The app applies the identical rule in one place
 * (`keypair-api.ts`, `deriveEcdhRange`).
 */
function suffixIsIndex(template, index) {
  const suffix = template.replaceAll('{i}', String(index));
  const bare = suffix.trim().replace(/^\[+/, '').replace(/\]+$/, '');
  return bare === String(index);
}

/** `mz_ecdh_range` → rows of `{ index, nonceAddress, publicKey, address }`. */
function scanRows(exports, request) {
  call(exports, 'zeta_arena_reset');
  const seedBytes = encoder.encode(request.seedHex);
  const pathBytes = encoder.encode(request.path);
  const cpBytes = new Uint8Array(33);
  for (let i = 0; i < 33; i++) cpBytes[i] = Number.parseInt(request.counterpartyHex.slice(2 * i, 2 * i + 2), 16);
  const templateBytes = encoder.encode(request.template);
  const nonceBytes = encoder.encode(request.nonceBasePath);

  const seedPtr = call(exports, 'runtime_malloc', seedBytes.length);
  const pathPtr = call(exports, 'runtime_malloc', pathBytes.length);
  const cpPtr = call(exports, 'runtime_malloc', 33);
  const tplPtr = call(exports, 'runtime_malloc', templateBytes.length);
  const noncePtr = call(exports, 'runtime_malloc', nonceBytes.length);
  // A row is ~160 bytes; the cap is generous so a longer address or key cannot truncate silently.
  const outCap = request.count * 200 + 64;
  const outPtr = call(exports, 'runtime_malloc', outCap);
  const memory = new Uint8Array(exports.memory.buffer);
  memory.set(seedBytes, seedPtr);
  memory.set(pathBytes, pathPtr);
  memory.set(cpBytes, cpPtr);
  memory.set(templateBytes, tplPtr);
  memory.set(nonceBytes, noncePtr);

  const status = call(
    exports,
    'mz_ecdh_range',
    seedPtr,
    seedBytes.length,
    pathPtr,
    pathBytes.length,
    cpPtr,
    tplPtr,
    templateBytes.length,
    noncePtr,
    nonceBytes.length,
    request.from,
    request.count,
    request.net,
    outPtr,
    outCap,
  );
  if (status !== 0) throw new Error(`${STATUS[status] ?? `status ${status}`} for ${request.path}`);
  let end = outPtr;
  while (end < outPtr + outCap && memory[end] !== 0) end++;
  const text = Buffer.from(memory.slice(outPtr, end)).toString('utf8');
  memory.fill(0, seedPtr, seedPtr + seedBytes.length);
  memory.fill(0, cpPtr, cpPtr + 33);
  memory.fill(0, outPtr, outPtr + outCap);

  return text
    .split('\n')
    .filter(Boolean)
    .map(line => {
      const [index, nonceAddress, publicKey, address] = line.split('|');
      return { index: Number(index), nonceAddress, publicKey, address };
    });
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

// ── The suffix scan ──────────────────────────────────────────────────────────────────────────
// One request per `scans[]` entry: same seed, same identity key, one invoice per suffix. The rows
// come from `freeze-scan.mjs` (core-rust), so this is a check against the other implementation, not
// against the same arithmetic twice.
const byCase = new Map(corpus.cases.map(entry => [entry.id, entry]));
let scanRows_checked = 0;
for (const scan of corpus.scans ?? []) {
  const base = byCase.get(scan.case);
  const seedHex = base?.expected?.seedHex;
  const expectedRows = scan.expected?.rows ?? [];
  if (!base || !seedHex || expectedRows.length === 0) {
    failed++;
    console.log(`  FAIL  ${scan.id}  the scan has no case or no frozen rows`);
    continue;
  }
  const template = composeTemplate(scan);
  let rows;
  try {
    rows = scanRows(exports, {
      seedHex,
      path: base.path,
      counterpartyHex: base.counterpartyPublicKey,
      template,
      nonceBasePath: scan.nonceBasePath ?? "m/0'/3'",
      from: scan.from ?? 0,
      count: scan.count ?? expectedRows.length,
      net: base.net === 'test' ? 1 : 0,
    });
  } catch (error) {
    failed++;
    console.log(`  FAIL  ${scan.id}  ${error.message}`);
    continue;
  }
  scanRows_checked += rows.length;
  if (rows.length !== expectedRows.length) {
    failed++;
    console.log(`  FAIL  ${scan.id}  ${rows.length} row(s) instead of ${expectedRows.length}`);
    continue;
  }
  // The module derives the nonce slot for every row; whether it is *shown* is the caller's rule.
  for (const row of rows) {
    if (!suffixIsIndex(scan.suffixTemplate, row.index)) row.nonceAddress = '';
  }
  const differences = [];
  for (const [position, row] of rows.entries()) {
    const expected = expectedRows[position];
    for (const field of ['index', 'nonceAddress', 'publicKey', 'address']) {
      if (String(row[field]) !== String(expected[field])) {
        differences.push(
          `${field} of row ${position}\n        expected ${expected[field]}\n        actual   ${row[field]}`,
        );
      }
    }
  }
  if (differences.length === 0) {
    const withNonce = rows.filter(row => row.nonceAddress).length;
    console.log(`  ok    ${scan.id}  ${rows.length} row(s), ${withNonce} with a nonce address  ${template}`);
    continue;
  }
  failed++;
  for (const line of differences) console.log(`  FAIL  ${scan.id}  ${line}`);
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
console.log(
  `\n[zeta] ${checked} case(s): the built module derives every recorded payment key itself ` +
    `(${scanRows_checked} scan row(s)).`,
);
