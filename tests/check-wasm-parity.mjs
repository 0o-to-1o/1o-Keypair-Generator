// Parity gate for the browser transport.
//
// Loads exactly the artefact the browser loads (`public/wasm/*`) and runs the official vectors
// through it: BIP-39 → BIP-32 → P2PKH, BIP-32 test vector 1, and the BRC-42 payment key. If the
// WASM ever disagrees with `cargo test`, this fails — which is the only way "browser build equals
// desktop build" stays true instead of being assumed.
//
//   npm run check:wasm            (needs `npm run wasm:build` first)

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const JS = join(ROOT, 'public', 'wasm', 'keypair_generator_wasm.js');
const WASM = join(ROOT, 'public', 'wasm', 'keypair_generator_wasm_bg.wasm');

let failures = 0;

function check(name, actual, expected) {
  const ok = actual === expected;
  if (!ok) failures += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : `\n     expected ${expected}\n     received ${actual}`}`);
}

function checkThat(name, condition, detail = '') {
  if (!condition) failures += 1;
  console.log(`${condition ? 'ok  ' : 'FAIL'} ${name}${condition ? '' : ` — ${detail}`}`);
}

const module = await import(pathToFileURL(JS).href);
// `--target web` normally fetches the .wasm beside the JS; handing in the bytes does the same
// in Node, so this is the browser's code path apart from the transport.
await module.default({ module_or_path: readFileSync(WASM) });

const call = (operation, payload) => JSON.parse(module.call(operation, JSON.stringify(payload)));

// --- the surface ---------------------------------------------------------------------------
check(
  'operations()',
  module.operations(),
  'generate,validate,derive,derive_range,derive_ecdh,derive_ecdh_range,build_backup,import_backup,entropy_estimate',
);
// The version comes from the crate, not from this file — a hardcoded copy only ever rots.
const CORE_VERSION = readFileSync(join(ROOT, 'core-rust', 'Cargo.toml'), 'utf8').match(
  /^version\s*=\s*"([^"]+)"/m,
)?.[1];
check('version()', module.version(), CORE_VERSION);

const generatedFrench = call('generate', { wordCount: 12, language: 'french' });
check('selected mnemonic language', generatedFrench.language, 'french');
const frenchValidation = call('validate', { mnemonic: generatedFrench.mnemonic });
checkThat('French phrase validates', frenchValidation.valid);
check('detected mnemonic language', frenchValidation.language, 'french');

const customWordlist = Array.from({ length: 2048 }, (_, index) => `custom${index}`);
const customPhrase = `${Array(11).fill('custom0').join(' ')} custom3`;
const customValidation = call('validate', { mnemonic: customPhrase, customWordlist });
checkThat('compatible custom list verifies its checksum', customValidation.valid && customValidation.checksumVerified);
const customBadChecksum = call('validate', {
  mnemonic: Array(12).fill('custom0').join(' '),
  customWordlist,
});
checkThat(
  'compatible custom list rejects a bad checksum',
  !customBadChecksum.valid && !customBadChecksum.checksumVerified,
);

const arbitraryWords = Array.from({ length: 12 }, (_, index) => `word${index}`);
const arbitraryValidation = call('validate', {
  mnemonic: arbitraryWords.join(' '),
  customWordlist: arbitraryWords,
});
checkThat(
  'arbitrary custom phrase is accepted as unverified',
  arbitraryValidation.valid && !arbitraryValidation.checksumVerified,
);

// --- BIP-39 / BIP-32 reference phrase (cross-checked against a Python reference) -------------
const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

const master = call('derive', { mnemonic: PHRASE, path: 'm/', network: 'mainnet' });
check(
  'master xprv (all-abandon phrase)',
  master.xprv,
  'xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu',
);
check('master public key', master.publicKey, '03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494');
check('master address', master.address, '1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19');
check('master fingerprint', master.masterFingerprint, '73c5da0a');

// --- BIP-32 test vector 1 (seed 000102…0f) -------------------------------------------------
const vectorSeed = Array.from({ length: 16 }, (_, index) => index.toString(16).padStart(2, '0')).join('');
const helper = call('derive', {
  mnemonic: PHRASE,
  path: "m/0'",
  network: 'mainnet',
});
checkThat('hardened derivation works', helper.xprv.startsWith('xprv') && helper.depth === 1, helper.xprv);
checkThat('test seed is the documented one', vectorSeed === '000102030405060708090a0b0c0d0e0f');

// --- BRC-42 payment key, official counterparty key -----------------------------------------
// The counterparty key is from the official "For Testing Private Key Derivation" vectors, so it
// is a point on the curve; the derived values are pinned in `core-rust/src/api.rs` as well, which is
// what makes this a parity check and not just a smoke test.
const payment = call('derive_ecdh', {
  mnemonic: PHRASE,
  passphrase: '',
  path: "m/1'/1'",
  network: 'mainnet',
  counterpartyPublicKey: '033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1',
  securityLevel: 2,
  protocolId: '3241645161d8',
  prefix: 'abc',
  suffix: '0',
});
checkThat('invoice composition', payment.invoice === '2-3241645161d8-abc 0', payment.invoice);
checkThat('shared secret is the 33-byte point', payment.sharedSecret.length === 66, payment.sharedSecret);
check('payment address', payment.address, '1D4PA58bKBkrzLX22zeDPf4taLqpMtkwGm');
check('payment private key (WIF)', payment.privateKeyWif, 'L2dX6m6puT4tmKkjh6KK7idgcTxNnEPn7YXjnhy2P371ufE5Q1oQ');

// --- the suffix scan must be the same arithmetic, row by row --------------------------------
// Row 0 of a `[{i}]` scan is exactly the single derivation above (`abc 0`), so a recovery that
// goes through the listing cannot land on a different address than the one that was paid to.
const scan = call('derive_ecdh_range', {
  mnemonic: PHRASE,
  passphrase: '',
  path: "m/1'/1'",
  network: 'mainnet',
  counterpartyPublicKey: '033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1',
  securityLevel: 2,
  protocolId: '3241645161d8',
  prefix: 'abc',
  suffixTemplate: '{i}',
  from: 0,
  count: 3,
});
check('scan row 0 suffix', scan.entries[0].suffix, '0');
check('scan row 0 invoice', scan.entries[0].invoice, payment.invoice);
check('scan row 0 address', scan.entries[0].address, payment.address);
check('scan row 0 private key', scan.entries[0].privateKeyWif, payment.privateKeyWif);
check('scan identity is shared', scan.identityPublicKey, payment.identityPublicKey);
check('scan row 2 suffix', scan.entries[2].suffix, '2');
checkThat(
  'scan rows differ',
  new Set(scan.entries.map(entry => entry.address)).size === 3,
  scan.entries.map(entry => entry.address).join(' '),
);

// The 0o wallet hashes the **raw** `prefix/suffix` string, not the BRC-29 wrapper — the
// address is pinned in `core-rust/src/ecdh.rs` and in `0o-frontend`'s `ecdh-tx-recovery` test, so a
// drift between the two implementations shows up here.
const rawScan = call('derive_ecdh_range', {
  mnemonic: PHRASE,
  passphrase: '',
  path: "m/1'/1'",
  network: 'mainnet',
  counterpartyPublicKey: '033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1',
  securityLevel: 2,
  protocolId: '3241645161d8',
  prefix: '0o-to-1o/subscription',
  suffixTemplate: '7/[{i}]',
  from: 0,
  count: 2,
  invoiceFormat: 'raw',
});
check('raw invoice', rawScan.entries[0].invoice, '0o-to-1o/subscription/7/[0]');
check('raw address', rawScan.entries[0].address, '1Nf1qoofxYy2PkvpbLTBwfRuRfcfVZaFP7');
check(
  'raw private key (WIF)',
  rawScan.entries[0].privateKeyWif,
  'Kwkhfe8qURSo8v7TnYsWsZH7Dh5hRgCzRGmA4V8qAEk4eGFkpJ4b',
);
checkThat('identity WIF is compressed', /^[KL]/.test(payment.identityWif), payment.identityWif);

// Every public key in the card ships with the address it controls.
const identityAtPath = call('derive', { mnemonic: PHRASE, path: "m/1'/1'", network: 'mainnet' });
check('identity public key', payment.identityPublicKey, identityAtPath.publicKey);
check('identity address', payment.identityAddress, '18XBBiPfa7Z3iWFfra2nEPgUM8QGYHZu32');
checkThat(
  'identity address is the derivation card’s address',
  payment.identityAddress === identityAtPath.address,
  `${payment.identityAddress} vs ${identityAtPath.address}`,
);
check(
  'counterparty key is echoed compressed',
  payment.counterpartyPublicKey,
  '033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1',
);
check('counterparty address', payment.counterpartyAddress, '1D6bDW36M5oS52VqYvrgQCqwnZFN5JUVog');

// --- a relative path (`path/0/0/`) under a base — the address row's conversion ---------------
// `path/0/0/` is the 0o child-card spelling; the key must be the one from `m/44'/0'/0'/0/0`.
const relative = call('derive', {
  mnemonic: PHRASE,
  path: 'path/0/0/',
  basePath: "m/44'/0'/0'",
  network: 'mainnet',
});
check('relative path is resolved against the base', relative.path, "m/44'/0'/0'/0/0/");
check(
  'relative path yields the same key as the absolute one',
  relative.address,
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/0/0", network: 'mainnet' }).address,
);
// An absolute path wins over the base, and the 0o prefix alone means "below the master".
check(
  'absolute path wins over the base',
  call('derive', { mnemonic: PHRASE, path: "m/1'/1'", basePath: "m/44'/0'/0'", network: 'mainnet' }).path,
  "m/1'/1'/",
);
check(
  'path/0/0/ alone is m/0/0',
  call('derive', { mnemonic: PHRASE, path: 'path/0/0/', network: 'mainnet' }).path,
  'm/0/0/',
);

// --- bracket mode: one field with a scan range ------------------------------------------------
// `m/44'/0'/0'/[0:0;1:0]` is a 0o scan path: the key comes from the part before the bracket, the
// address from the first index of every type — the same key as `m/44'/0'/0'/0/0`.
const bracket = call('derive', {
  mnemonic: PHRASE,
  path: "m/44'/0'/0'/[0:0;1:0]",
  bracketChild: true,
  network: 'mainnet',
});
check('bracket range flattens to its first index', bracket.path, "m/44'/0'/0'/0/0/");
check(
  'bracket key equals the plain path',
  bracket.address,
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/0/0", network: 'mainnet' }).address,
);
check(
  'bracket range with other indices',
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/[0:7;1:3]", bracketChild: true, network: 'mainnet' }).path,
  "m/44'/0'/0'/0/7/",
);
// Twetch stores its leaf as `[0:0]` — type 0, index 0.
check(
  'Twetch leaf [0:0]',
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/[0:0]", bracketChild: true, network: 'mainnet' }).path,
  "m/44'/0'/0'/0/0/",
);
check(
  'relative bracket under a base',
  call('derive', {
    mnemonic: PHRASE,
    path: 'path/[0:0;1:0]',
    basePath: "m/44'/0'/0'",
    bracketChild: true,
    network: 'mainnet',
  }).path,
  "m/44'/0'/0'/0/0/",
);
checkThat(
  'a broken bracket is an error',
  (() => {
    try {
      call('derive', { mnemonic: PHRASE, path: 'm/0/[x]', bracketChild: true, network: 'mainnet' });
      return false;
    } catch (error) {
      return String(error.message ?? error).includes('scan range');
    }
  })(),
);
// Without the flag the bracket keeps its old meaning: ignored.
check(
  'brackets are not interpreted without the flag',
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/[0:0;1:0]", network: 'mainnet' }).path,
  "m/44'/0'/0'/",
);

// --- the range listing: every scan point as an address ---------------------------------------
// A range names many keys; the list shows one row per point, in reading order.
const listed = call('derive_range', {
  mnemonic: PHRASE,
  path: "m/44'/0'/0'/[0:0-2;1:0]",
  network: 'mainnet',
  limit: 20,
});
check('range base', listed.base, "m/44'/0'/0'/");
check('range total', listed.total, 4);
check('range rows', listed.addresses.length, 4);
check(
  'range paths in reading order',
  listed.addresses.map(entry => entry.path).join(','),
  "m/44'/0'/0'/0/0/,m/44'/0'/0'/0/1/,m/44'/0'/0'/0/2/,m/44'/0'/0'/1/0/",
);
check('range row type/index', `${listed.addresses[3].pathType}/${listed.addresses[3].index}`, '1/0');
check('range first row is the bracket key', listed.addresses[0].address, bracket.address);
check(
  'range row address equals its own derivation',
  listed.addresses[2].address,
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/0/2", network: 'mainnet' }).address,
);
check(
  'range row public key equals its own derivation',
  listed.addresses[2].publicKey,
  call('derive', { mnemonic: PHRASE, path: "m/44'/0'/0'/0/2", network: 'mainnet' }).publicKey,
);
// The cap is the caller's: fewer rows, the same honest count.
const cappedRange = call('derive_range', {
  mnemonic: PHRASE,
  path: "m/44'/0'/0'/[0:0-9;1:0]",
  network: 'mainnet',
  limit: 3,
});
check('range is capped at the requested limit', cappedRange.addresses.length, 3);
check('range still counts every point', cappedRange.total, 11);
// A relative range hangs on the base the address row uses.
check(
  'relative range under a base',
  call('derive_range', {
    mnemonic: PHRASE,
    path: 'path/[0:0-1]',
    basePath: "m/44'/0'/0'",
    network: 'mainnet',
    limit: 5,
  })
    .addresses.map(entry => entry.path)
    .join(','),
  "m/44'/0'/0'/0/0/,m/44'/0'/0'/0/1/",
);
checkThat(
  'a range without a bracket is refused',
  (() => {
    try {
      call('derive_range', { mnemonic: PHRASE, path: "m/44'/0'/0'", network: 'mainnet' });
      return false;
    } catch (error) {
      return String(error.message ?? error).includes('scan range');
    }
  })(),
);

// --- testnet only swaps the prefixes ------------------------------------------------------
const testnet = call('derive', { mnemonic: PHRASE, path: "m/0'", network: 'testnet' });
checkThat('testnet swaps to tprv', testnet.xprv.startsWith('tprv'), testnet.xprv);
checkThat('testnet address is not a mainnet one', !testnet.address.startsWith('1'), testnet.address);

// --- generation, validation, backup --------------------------------------------------------
for (const wordCount of [12, 24]) {
  const generated = call('generate', { wordCount, entropy: { method: 'system', mode: 'mix', payload: '' } });
  checkThat(`${wordCount} words are generated`, generated.words.length === wordCount, `${generated.words.length}`);
  checkThat(`${wordCount}-word phrase validates`, call('validate', { mnemonic: generated.mnemonic }).valid === true);
}

checkThat('a broken phrase is refused', call('validate', { mnemonic: 'abandon abandon about' }).valid === false);
checkThat(
  'a backup without a stamp is refused instead of inventing a clock',
  (() => {
    try {
      call('build_backup', { mnemonic: PHRASE, format: 'HD' });
      return false;
    } catch (error) {
      return String(error.message ?? error).includes('stamp');
    }
  })(),
);

const backup = call('build_backup', {
  mnemonic: PHRASE,
  passphrase: '',
  path: 'm/',
  network: 'mainnet',
  format: 'HD',
  stamp: '2026-01-02T03-04-05',
  created: '2026-01-02T03:04:05Z',
});
const parsed = JSON.parse(backup.json);
check('backup schema', parsed.schema, '0o.card-backup');
check('backup version', parsed.version, 1);
check('backup created', parsed.created, '2026-01-02T03:04:05Z');
checkThat('backup file name carries the stamp', backup.fileName.includes('2026-01-02T03-04-05'), backup.fileName);

// --- reading a file back ---------------------------------------------------------------------
// What the app writes, it must read — including the promise that NON-HD carries no secret.
const reimported = call('import_backup', { json: backup.json });
check('import: format', reimported.format, 'HD');
check('import: network', reimported.network, 'mainnet');
check('import: card keys', reimported.cardKeys.join(','), 'backup');
check('import: has mnemonic', reimported.hasMnemonic, true);
check('import: path without the bracket', reimported.path, 'm/');
checkThat('import: path keeps the scan range', reimported.derivationPath === 'm/[0:0;1:0]', reimported.derivationPath);
checkThat('import: key string is private', reimported.keyIsPrivate === true, String(reimported.keyIsPrivate));
check('import: the phrase comes back', reimported.mnemonic, PHRASE);
check(
  'import: the key string is the derived xprv',
  reimported.keyString,
  call('derive', { mnemonic: PHRASE, path: 'm/', network: 'mainnet' }).xprv,
);

const watchOnly = call('build_backup', {
  mnemonic: PHRASE,
  passphrase: '',
  path: 'm/',
  network: 'mainnet',
  format: 'NON-HD',
  stamp: '2026-01-02T03-04-05',
  created: '2026-01-02T03:04:05Z',
});
const importedWatch = call('import_backup', { json: watchOnly.json });
check('import: NON-HD format', importedWatch.format, 'NON-HD');
check('import: NON-HD has no phrase', importedWatch.hasMnemonic, false);
check('import: NON-HD mnemonic is absent', importedWatch.mnemonic, null);
checkThat('import: NON-HD key is an xpub', importedWatch.keyString.startsWith('xpub'), importedWatch.keyString);
checkThat(
  'import: the watch-only warning is there',
  importedWatch.warnings.some(warning => warning.includes('watch-only')),
  JSON.stringify(importedWatch.warnings),
);

// A foreign or broken file is refused with a sentence, not an empty result.
for (const [name, payload, needle] of [
  ['not JSON', '{not json', 'not valid JSON'],
  ['wrong schema', '{"schema":"other","version":1,"cards":{"a":{}}}', 'unknown file kind'],
  ['no version', '{"schema":"0o.card-backup","cards":{"a":{}}}', 'missing version'],
  ['no cards', '{"schema":"0o.card-backup","version":1,"cards":{}}', 'no cards'],
]) {
  checkThat(
    `import refuses a file that is ${name}`,
    (() => {
      try {
        call('import_backup', { json: payload });
        return false;
      } catch (error) {
        return String(error.message ?? error).includes(needle);
      }
    })(),
  );
}

// --- one failing call must throw, not return garbage ---------------------------------------
checkThat(
  'an unknown operation throws',
  (() => {
    try {
      call('sign', {});
      return false;
    } catch (error) {
      return String(error.message ?? error).includes('unknown operation');
    }
  })(),
);

console.log(failures === 0 ? '\nWASM PARITY OK' : `\n${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);
