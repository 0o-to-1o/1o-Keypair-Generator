// gen-cases.mjs — `chain-cases.json` → `build/chain_gen.z` (constants for compare_chain.z).
//
// The three-stage chain as in the interface. In Zeta **nothing is parsed**, everything goes into the
// translation unit as a constant (house pattern: `tools/pack_text.py`).
//
// What happens here and why:
//  * **Word indices**: `bip39_seed` wants the words as an `I6` tree; it carries **5 words of 11 bits
//    each per i64** (small to large: word k sits in `iget(x, k/5)` at bit `11*(k%5)` — read up in
//    `bip39_word_at`, not guessed). So 24 words → 6 i64. The word→index mapping comes
//    from the official wordlist `core-rust/data/english.txt`.
//  * **Passphrase**: the UTF-8 bytes of the NFKD-normalised passphrase, one byte per i64 element
//    (like prefix/nonce), with an offset table. `bip39_seed_bytes` builds the salt ("mnemonic" +
//    passphrase) from them. Salt + 4-byte PBKDF2 counter must fit one SHA-512 block, so at most
//    52 bytes.
//  * **Bytes** for prefix/nonce/counterparty: ASCII or hex, byte = character.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, '..', '..');
const corpus = JSON.parse(readFileSync(resolve(HERE, 'chain-cases.json'), 'utf8'));
const outFile = resolve(HERE, '..', 'build', 'chain_gen.z');
mkdirSync(dirname(outFile), { recursive: true });

// ── Wordlist: word -> index (order of the file = BIP-39 index) ──────────────────────────────
const WORDLIST_PATH = resolve(REPO, 'core-rust', 'data', 'english.txt');
const words = readFileSync(WORDLIST_PATH, 'utf8')
  .split('\n')
  .map(w => w.trim())
  .filter(Boolean);
if (words.length !== 2048) throw new Error(`wordlist has ${words.length} entries instead of 2048`);
const indexOf = new Map(words.map((w, i) => [w, i]));

const hex64 = v => '0x' + BigInt(v).toString(16).toUpperCase().padStart(16, '0');
const num = v => String(v);

function packWords(phrase) {
  const list = phrase.trim().split(/\s+/);
  const slots = new Array(Math.ceil(list.length / 5)).fill(0n);
  list.forEach((w, k) => {
    const idx = indexOf.get(w);
    if (idx === undefined) throw new Error(`word is not in the BIP-39 list: ${w}`);
    slots[Math.floor(k / 5)] |= BigInt(idx) << BigInt(11 * (k % 5));
  });
  while (slots.length < 6) slots.push(0n); // always 6 words (I6)
  return { slots, count: list.length };
}

const cWordN = [],
  cWord = [];
const cPassOff = [0],
  cPassBytes = [],
  cPassLen = [];
const cPhrOff = [0],
  cPhrBytes = [],
  cPhrLen = [];
const cNet = [],
  cStepOff = [0],
  cSteps = [];
const cPfxOff = [0],
  cPfxBytes = [],
  cPfxLen = [];
const cNonOff = [0],
  cNonBytes = [],
  cNonLen = [];
const cSuffix = [];
const cSuffixMode = [],
  cSuffixIdx = [];
const cCpOff = [0],
  cCpBytes = [];

for (const c of corpus.cases) {
  const { slots, count } = packWords(c.mnemonic);
  cWordN.push(count);
  cWord.push(...slots);

  // BIP-39 normalises the passphrase with NFKD before it enters PBKDF2. Rust does that itself; the
  // Zeta side gets the normalised UTF-8 bytes, so both receive identical input.
  const pass = Buffer.from((c.passphrase ?? '').normalize('NFKD'), 'utf8');
  // Any length works — the salt is hashed over as many SHA-512 blocks as it needs. The 1024 is a
  // corpus bound, not a product limit (a 1 KB constant would only bloat the generated unit).
  if (pass.length > 1024) {
    throw new Error(`corpus passphrase longer than 1024 bytes: ${pass.length} (${c.id})`);
  }
  cPassBytes.push(...pass);
  cPassLen.push(pass.length);
  cPassOff.push(cPassBytes.length);

  // The sentence as the app hands it to a host adapter: NFKD, lower case, single spaces.
  const phr = Buffer.from(c.mnemonic.normalize('NFKD').trim().toLowerCase().split(/\s+/u).join(' '), 'utf8');
  cPhrBytes.push(...phr);
  cPhrLen.push(phr.length);
  cPhrOff.push(cPhrBytes.length);

  cNet.push(c.net === 'test' ? 1 : 0);
  for (const s of c.steps) cSteps.push(s);
  cStepOff.push(cSteps.length);

  const px = Buffer.from(c.prefix, 'ascii');
  cPfxBytes.push(...px);
  cPfxLen.push(px.length);
  cPfxOff.push(cPfxBytes.length);

  const nn = Buffer.from(c.nonce ?? '', 'ascii');
  cNonBytes.push(...nn);
  cNonLen.push(nn.length);
  cNonOff.push(cNonBytes.length);

  cSuffix.push(Number(c.suffix));
  if (c.suffixMode === 'address') {
    cSuffixMode.push(1);
    if (c.suffixIndex === null || c.suffixIndex === undefined) {
      throw new Error(`suffixMode=address without suffixIndex for ${c.id}`);
    }
    cSuffixIdx.push(Number(c.suffixIndex));
  } else {
    cSuffixMode.push(0);
    cSuffixIdx.push(0);
    if (!/^\d+$/.test(String(c.suffix))) throw new Error(`suffix must be a number: ${c.suffix}`);
  }

  const cp = Buffer.from(c.counterpartyPublicKey, 'hex');
  if (cp.length !== 33) throw new Error(`counterparty is not 33 bytes: ${cp.length}`);
  cCpBytes.push(...cp);
  cCpOff.push(cCpBytes.length);
}

const arr = (name, values, asHex = false) =>
  values.length
    ? `const ${name}: [i64; ${values.length}] = [${values.map(asHex ? hex64 : num).join(', ')}];`
    : `const ${name}: [i64; 1] = [0];  // Empty array placeholder.`;

const lines = [
  '// GENERATED by compare/gen-cases.mjs — do not edit.',
  `// ${corpus.cases.length} cases from chain-cases.json (oracle: ${corpus.oracle})`,
  `const C_COUNT: i64 = ${corpus.cases.length};`,
  arr('C_WORDN', cWordN),
  arr('C_WORD', cWord, true),
  arr('C_PASSB', cPassBytes),
  arr('C_PASSLEN', cPassLen),
  arr('C_PASSOFF', cPassOff),
  arr('C_PHRASE', cPhrBytes),
  arr('C_PHRASELEN', cPhrLen),
  arr('C_PHRASEOFF', cPhrOff),
  arr('C_NET', cNet),
  arr('C_STEPOFF', cStepOff),
  arr('C_STEPS', cSteps),
  arr('C_PFXOFF', cPfxOff),
  arr('C_PFXLEN', cPfxLen),
  arr('C_PREFIX', cPfxBytes),
  arr('C_NONOFF', cNonOff),
  arr('C_NONLEN', cNonLen),
  arr('C_NONCE', cNonBytes),
  arr('C_SUFFIX', cSuffix),
  // 0 = the suffix is the number, 1 = the suffix is the address of the child keypair at position C_SUFFIXIDX
  arr('C_SUFFIXMODE', cSuffixMode),
  arr('C_SUFFIXIDX', cSuffixIdx),
  arr('C_CPOFF', cCpOff),
  arr('C_CP', cCpBytes),
];

writeFileSync(outFile, lines.join('\n') + '\n', 'utf8');
console.log(`chain_gen.z: ${corpus.cases.length} cases, wordlist ${words.length}, ${cSteps.length} steps → ${outFile}`);
