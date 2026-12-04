// Compare the Rust and Zeta implementations against the frozen oracle.
//
//   1. Mnemonic  -> Seed
//   2. BIP-32    -> child keypair at the path
//   3. ECDH      -> payment address **from that child keypair** (BRC-42, 0o shape of the calculation)
//
// Each field must agree across Rust, Zeta, and the frozen oracle.
//
// Calls:
//   node core-zeta/compare/run.mjs              # build + compare (first build)
//   node core-zeta/compare/run.mjs --no-build   # use the existing Zeta binary
//
// On Windows, the Zeta build and binary run in WSL. Linux runs them directly.
// Environment: `WSL_DISTRO` (default archlinux), `ZETA_BUILD_DIR` (Linux path),
// `GENERATOR_CORE` (default: this repo folder).
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..');
const ZETA_BUILD_DIR = process.env.ZETA_BUILD_DIR ?? '/tmp/1o-keypair-generator-zeta';
const ZETA_BIN = `${ZETA_BUILD_DIR}/compare_chain`;
const DISTRO = process.env.WSL_DISTRO ?? 'archlinux';
const USE_WSL = process.platform === 'win32';
const NO_BUILD = process.argv.includes('--no-build');

const corpus = JSON.parse(readFileSync(resolve(HERE, 'chain-cases.json'), 'utf8'));

// Column order **exactly** as `parity_runner --chain` and `compare_chain.z` print them.
const STEPS = [
  { title: 'Step 1 — mnemonic → seed', fields: [['seed', 'seedHex']] },
  {
    title: 'Step 2 — BIP-32 (child keypair at the path)',
    fields: [
      ['xprv', 'bip32.xprv'],
      ['xpub', 'bip32.xpub'],
      ['address', 'bip32.address'],
      ['publicKey', 'bip32.publicKey'],
      ['masterFingerprint', 'bip32.masterFingerprint'],
      ['depth', 'bip32.depth'],
    ],
  },
  {
    title: 'Step 3 — ECDH from the child keypair',
    fields: [
      ['invoice', 'ecdh.invoice'],
      ['sharedSecret', 'ecdh.sharedSecret'],
      ['tweak', 'ecdh.tweak'],
      ['identityPublicKey', 'ecdh.identityPublicKey'],
      ['identityAddress', 'ecdh.identityAddress'],
      ['ecdhPublicKey', 'ecdh.publicKey'],
      ['ecdhAddress', 'ecdh.address'],
      ['counterpartyAddress', 'ecdh.counterpartyAddress'],
    ],
  },
];

function fail(msg) {
  console.error(`\nError: ${msg}`);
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
          `ZETA_BUILD_DIR=${ZETA_BUILD_DIR}`,
          ...args.map(arg => (/^[A-Za-z]:[\\/]/.test(arg) ? linuxPath(arg) : arg)),
        ],
      ]
    : [args[0], args.slice(1)];
  const r = spawnSync(command[0], command[1], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ZETA_BUILD_DIR },
  });
  if (r.error) fail(`${USE_WSL ? 'WSL' : 'Linux'} command failed: ${r.error.message}`);
  return r;
}

// ── Build the Zeta side ────────────────────────────────────────────────────────────────────
if (!NO_BUILD) {
  const g = spawnSync(process.execPath, [resolve(HERE, 'gen-cases.mjs')], { encoding: 'utf8' });
  if (g.status !== 0) fail(`gen-cases.mjs: ${g.stderr || g.stdout}`);
  process.stdout.write(g.stdout);

  const script = resolve(HERE, 'build-zeta.sh');
  const b = runLinux(['bash', script]);
  process.stdout.write(b.stdout ?? '');
  if (b.status !== 0) {
    process.stderr.write(b.stderr ?? '');
    fail(`Zeta build failed (exit ${b.status}); see the output above.`);
  }
}

// ── Both sides compute ─────────────────────────────────────────────────────────────────────
const input =
  corpus.cases
    .map(c =>
      [
        c.id,
        c.mnemonic,
        c.passphrase,
        c.path,
        c.net,
        c.counterpartyPublicKey,
        c.prefix,
        c.suffix,
        c.nonce ?? '',
        c.suffixMode ?? 'counter',
        c.suffixIndex ?? 0,
      ].join('\t'),
    )
    .join('\n') + '\n';

const rust = spawnSync(
  'cargo',
  ['run', '-q', '-p', 'keypair-generator-core', '--bin', 'parity_runner', '--', '--chain'],
  { cwd: process.env.GENERATOR_CORE ?? REPO, input, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
);
if (rust.error) fail(`cargo run: ${rust.error.message}`);
if (rust.status !== 0) fail(`Rust-Runner Exit ${rust.status}\n${rust.stderr}`);

const zeta = runLinux([ZETA_BIN]);
// This program returns 1 on success; crashes and validation failures return other codes.
if (zeta.status !== 0 && zeta.status !== 1) {
  process.stderr.write(zeta.stderr ?? '');
  fail(`Zeta runner exited with ${zeta.status}. Build it first by omitting --no-build.`);
}

const parse = (text, idOf) => {
  const m = new Map();
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    const f = line.split('|');
    const id = idOf(f[0]);
    if (id) m.set(id, f.slice(1));
  }
  return m;
};
const R = parse(rust.stdout, id => id);
const Z = parse(zeta.stdout, idx => corpus.cases[Number(idx)]?.id); // Zeta prints the index

// ── Compare and report ─────────────────────────────────────────────────────────────────────
let checks = 0;
let bad = 0;

for (const c of corpus.cases) {
  console.log(`\n${'═'.repeat(78)}`);
  console.log(`${c.id}  ${c.label}`);
  const suffixInfo =
    c.suffixMode === 'address'
      ? `Suffix = child address at index ${c.suffixIndex} under ${c.path}`
      : `Suffix = counter ${c.suffix}`;
  console.log(`   Path ${c.path} · Network ${c.net} · ${suffixInfo}` + `${c.nonce ? ` · Nonce [${c.nonce}]` : ''}`);

  const r = R.get(c.id);
  const z = Z.get(c.id);
  if (!r || !z) {
    console.log(`  ⚠️  Missing row (Rust: ${!!r}, Zeta: ${!!z})`);
    bad++;
    continue;
  }

  let offset = 0;
  for (const step of STEPS) {
    console.log(`  ${step.title}`);
    for (const [, path] of step.fields) {
      const name = path.split('.').pop();
      const vr = r[offset] ?? '(missing)';
      const vz = z[offset] ?? '(missing)';
      const vo = path.split('.').reduce((o, k) => o?.[k], c.expected);
      offset++;
      checks++;

      const okRz = vr === vz;
      const okOz = vo === undefined ? true : String(vo) === vz;
      const okOr = vo === undefined ? true : String(vo) === vr;

      if (okRz && okOz && okOr) {
        console.log(`    ✅ ${name.padEnd(20)} ${vr}`);
      } else {
        bad++;
        console.log(`    ⚠️  ${name.padEnd(20)} Rust=${vr}`);
        console.log(`        ${''.padEnd(20)} Zeta=${vz}`);
        if (vo !== undefined) console.log(`        ${''.padEnd(20)} oracle=${vo}`);
        if (!okRz) console.log('        → Rust and Zeta differ');
        if (!okOz) console.log('        → Zeta differs from the oracle');
        if (!okOr) console.log('        → Rust differs from the oracle');
      }
    }
  }

  // The network applies to the whole chain, not to one stage. The expected value is in `cases[].net`
  // (not in `expected` — that only holds the three stages).
  const vr = r[offset] ?? '(missing)';
  const vz = z[offset] ?? '(missing)';
  const vo = c.net;
  checks++;
  if (vr === vz && vr === vo) {
    console.log(`    ✅ ${'net'.padEnd(20)} ${vr}`);
  } else {
    bad++;
    console.log(`  ⚠️  net  Rust=${vr} Zeta=${vz} oracle=${vo}`);
  }
}

console.log(`\n${'═'.repeat(78)}`);
console.log(`${checks} field comparisons in ${corpus.cases.length} cases, ${bad} deviation(s).`);
if (bad === 0) {
  console.log('IDENTICAL: mnemonic → BIP-32 child → ECDH agree across core-rust, core-zeta, and the oracle.');
  process.exit(0);
}
console.log('NOT IDENTICAL — see deviations above.');
process.exit(1);
