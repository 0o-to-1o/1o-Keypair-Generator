// freeze-scan.mjs — writes `scans[].expected` in `chain-cases.json` from **core-rust**.
//
// A suffix scan is a list, not a record, so its oracle values are frozen the same way the case
// fields were: the implementation under test must never be its own oracle. Rust derives the rows
// (`ecdh::derive_range`, the same code the app runs) and they are written into the corpus, where
// `ecdh.mjs` reads them back and feeds them through `mz_ecdh_range`.
//
// Input is the request block of each scan (`case` names the case whose mnemonic/path/counterparty
// it reuses), so a scan is described once and its expectation is derived.
//
// Usage: node core-zeta/compare/freeze-scan.mjs           # write
//        node core-zeta/compare/freeze-scan.mjs --check   # compare only, exit 1 on drift

import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..');
const CORPUS = resolve(HERE, 'chain-cases.json');
const check = process.argv.includes('--check');

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8'));
if (!Array.isArray(corpus.scans) || corpus.scans.length === 0) {
  throw new Error('chain-cases.json has no `scans` array — nothing to freeze');
}
const byId = new Map(corpus.cases.map(c => [c.id, c]));

const requests = corpus.scans.map(scan => {
  const base = byId.get(scan.case);
  if (!base) throw new Error(`scan ${scan.id} names an unknown case: ${scan.case}`);
  return {
    id: scan.id,
    mnemonic: base.mnemonic,
    passphrase: base.passphrase ?? '',
    path: base.path,
    net: base.net,
    counterpartyPublicKey: base.counterpartyPublicKey,
    prefix: scan.prefix,
    suffixTemplate: scan.suffixTemplate,
    invoiceFormat: scan.invoiceFormat ?? 'raw',
    securityLevel: scan.securityLevel ?? 2,
    protocolId: scan.protocolId ?? '3241645161d8',
    random: scan.random ?? '',
    from: scan.from ?? 0,
    count: scan.count ?? 10,
    nonceBasePath: scan.nonceBasePath ?? "m/0'/3'",
  };
});

const result = spawnSync(
  'cargo',
  ['run', '-q', '-p', 'keypair-generator-core', '--bin', 'parity_runner', '--', '--ecdh-range'],
  { cwd: REPO, input: requests.map(request => JSON.stringify(request)).join('\n') + '\n', encoding: 'utf8' },
);
if (result.error) throw new Error(`cargo run: ${result.error.message}`);
if (result.status !== 0) throw new Error(`cargo run exited ${result.status}: ${result.stderr ?? ''}`);

const rows = new Map(requests.map(request => [request.id, []]));
for (const line of (result.stdout ?? '').split('\n')) {
  if (!line.trim()) continue;
  const [id, index, invoice, nonceAddress, publicKey, address] = line.split('|');
  if (!rows.has(id)) throw new Error(`the runner answered for an unknown scan: ${line}`);
  if (index === undefined || invoice === undefined || address === undefined) {
    throw new Error(`the runner refused ${id}: ${line}`);
  }
  rows.get(id).push({ index: Number(index), invoice, nonceAddress, publicKey, address });
}

let drift = 0;
for (const scan of corpus.scans) {
  const fresh = rows.get(scan.id) ?? [];
  if (fresh.length === 0) throw new Error(`the runner produced no rows for ${scan.id}`);
  const frozen = scan.expected?.rows ?? [];
  if (check) {
    const same = JSON.stringify(frozen) === JSON.stringify(fresh);
    if (!same) {
      drift++;
      console.log(`[scan] ${scan.id}: frozen rows differ from core-rust (${frozen.length} vs ${fresh.length})`);
    } else {
      console.log(`[scan] ${scan.id}: ${fresh.length} row(s) match`);
    }
    continue;
  }
  scan.expected = { rows: fresh };
  const withNonce = fresh.filter(row => row.nonceAddress).length;
  console.log(`[scan] ${scan.id}: ${fresh.length} row(s), ${withNonce} with a nonce address`);
}

if (check) {
  if (drift > 0) {
    console.log(`[scan] ${drift} scan(s) drifted — rerun without --check to refreeze`);
    process.exit(1);
  }
  console.log('[scan] all frozen rows agree with core-rust');
} else {
  writeFileSync(CORPUS, JSON.stringify(corpus, null, 2) + '\n', 'utf8');
  console.log(`[scan] ${corpus.scans.length} scan(s) frozen into chain-cases.json`);
}
