/**
 * The optional Zeta backend — BIP-39 seed **and key derivation** by the Zeta build in
 * `public/zeta/`.
 *
 * Zeta does the work here, not a wrapper around Rust: `mz_bip39_seed` runs PBKDF2-HMAC-SHA-512 inside
 * the module, and `mz_derive_pubkey` walks the BIP-32 path (`root_from_seed` → `ckdpriv_child` per
 * segment) and multiplies on the curve (`pt_mul_g_tbl`) to the compressed public key. Both were
 * verified against the frozen corpus before they were wired in: `npm run test:zeta` (native, Rust
 * oracle) and `npm run derive:zeta` (the built module, every corpus path).
 *
 * What that costs: Zeta's scalar multiplication and modular inversion branch on secret digits
 * (measured, see `core-zeta/README.md`, "Security gate"), so a call is timed by an observer. The app
 * therefore **compares** the Zeta point with the Rust one and refuses to show a key on disagreement
 * (`deriveThroughSeed` in `keypair-api.ts`) — the cross-check, not silence, is the safety net.
 *
 * The module is a raw WebAssembly file (`npm run zeta:wasm`), not a `wasm-bindgen` artefact: the
 * ABI is `runtime_malloc` + one entry point + a result buffer, documented in `core-zeta/src/entry.z`.
 *
 * Pointers never leave this module. Each call resets the module's bump allocator, copies the input
 * in, reads 64 bytes out, and overwrites both buffers — a released Zeta buffer may have carried the
 * passphrase. What cannot be overwritten is the JavaScript string the caller passed in; a JS string
 * is immutable and lives until the engine collects it (see `SECURITY.md`, "Out of scope").
 */

/** `entry.z` status codes — the module's whole error vocabulary. */
const STATUS_MESSAGES: Record<number, string> = {
  1: 'the seed phrase is empty',
  2: 'an argument is out of range (phrase or passphrase too long)',
  3: 'the checksum of the word indices does not match',
  4: 'a path segment is not a number',
  5: 'the derivation failed (invalid child key)',
  6: 'the seed is not whole hex of 16…64 bytes',
  7: 'the output buffer is too small',
  8: 'the counterparty key is not a valid compressed point',
  9: 'the invoice template carries no {i}',
  10: 'the scan range leaves the non-hardened BIP32 indices',
  90: 'this entry point is not implemented in the Zeta build',
};

export class ZetaUnavailable extends Error {}

// The module is linked straight from LLVM IR (`wasm-ld`, no bindings layer), so its exports take and
// return `i64` — JavaScript sees those as **BigInt**. A `Number` argument throws
// `Cannot convert 93 to a BigInt`, and every pointer comes back as a BigInt; `alloc` is the one
// place that converts (64-bit pointers stay well below 2^53 here).
interface ZetaExports {
  memory: WebAssembly.Memory;
  runtime_malloc(size: bigint): bigint;
  zeta_arena_reset(): bigint;
  mz_bip39_seed(phrasePtr: bigint, phraseLen: bigint, passPtr: bigint, passLen: bigint, outPtr: bigint): bigint;
  mz_bip39_entropy_to_indices(entPtr: bigint, entLen: bigint, outPtr: bigint): bigint;
  mz_bip39_check_indices(idxPtr: bigint, words: bigint): bigint;
  mz_derive_pubkey(seedHexPtr: bigint, seedHexLen: bigint, pathPtr: bigint, pathLen: bigint, out33: bigint): bigint;
  mz_ecdh(
    seedHexPtr: bigint,
    seedHexLen: bigint,
    pathPtr: bigint,
    pathLen: bigint,
    cp33: bigint,
    invPtr: bigint,
    invLen: bigint,
    net: bigint,
    outPtr: bigint,
    outCap: bigint,
  ): bigint;
  mz_derive_key(
    seedHexPtr: bigint,
    seedHexLen: bigint,
    pathPtr: bigint,
    pathLen: bigint,
    net: bigint,
    outPtr: bigint,
    outCap: bigint,
  ): bigint;
  mz_ecdh_range(
    seedHexPtr: bigint,
    seedHexLen: bigint,
    pathPtr: bigint,
    pathLen: bigint,
    cp33: bigint,
    tplPtr: bigint,
    tplLen: bigint,
    noncePtr: bigint,
    nonceLen: bigint,
    first: bigint,
    count: bigint,
    net: bigint,
    outPtr: bigint,
    outCap: bigint,
  ): bigint;
}

const alloc = (exports: ZetaExports, size: number): number => Number(exports.runtime_malloc(BigInt(size)));

// The bump allocator in `wasm_host_allocator.ll` starts at 16 MiB (`@zc_bump = 16777216`); everything
// below it is statics and stack. `zeta_arena_live` is a stub that returns 0, so the host wipes a fixed
// window large enough for anything these entry points allocate (the largest is a few KiB), instead of
// trusting a size the module does not report. A seed, a salt or an xprv must not survive the call
// that produced it — `zeta_arena_reset` alone only moves the pointer back.
const ARENA_BASE = 16 * 1024 * 1024;
const ARENA_WIPE_BYTES = 4 * 1024 * 1024;

function wipeArena(exports: ZetaExports): void {
  const memory = new Uint8Array(exports.memory.buffer);
  const end = Math.min(ARENA_BASE + ARENA_WIPE_BYTES, memory.length);
  memory.fill(0, ARENA_BASE, end);
}

/** A module built before the index entry points existed has them missing — say so, don't guess. */
function requireExport(
  exports: ZetaExports,
  name:
    | 'mz_bip39_entropy_to_indices'
    | 'mz_bip39_check_indices'
    | 'mz_derive_pubkey'
    | 'mz_derive_key'
    | 'mz_ecdh'
    | 'mz_ecdh_range',
): void {
  if (typeof exports[name] !== 'function') {
    throw new Error(
      `this Zeta module has no ${name} — rebuild it with \`npm run zeta:wasm\` (the seed path still works)`,
    );
  }
}

/** `localStorage`-free, once per page: the compiled module is the expensive part. */
let pending: Promise<ZetaExports> | null = null;

/** The instance's memory, needed by the one host import the current artefact declares. */
const memoryHolder: { memory: WebAssembly.Memory | null; view(): Uint8Array } = {
  memory: null,
  view() {
    if (!this.memory) throw new Error('the Zeta module asked for host memory before it was instantiated');
    return new Uint8Array(this.memory.buffer);
  },
};

/**
 * `env.snprintf` — the module links against it because `text_in`/`hex2` in the vendored sources use
 * it. Only `%c`, `%ld`/`%d` and `%0Nx` are implemented, which is all the derivation path can reach;
 * anything else throws instead of writing garbage. A later module build drops the dependency
 * (`mz_derive_key` reads the address characters with `schar`), but an older artefact must still work.
 */
function snprintfImport(): (bufPtr: bigint, capPtr: bigint, fmtPtr: bigint, value: bigint) => bigint {
  return (bufPtrRaw, capPtrRaw, fmtPtrRaw, valueRaw) => {
    // Every parameter is `i64` in the module's ABI, so JavaScript gets BigInt and must narrow first.
    const bufPtr = Number(bufPtrRaw);
    const capPtr = Number(capPtrRaw);
    const fmtPtr = Number(fmtPtrRaw);
    const value = Number(valueRaw);
    const memory = memoryHolder.view();
    let cursor = fmtPtr;
    let out = bufPtr;
    const left = (): number => capPtr - (out - bufPtr);
    const putc = (code: number): void => {
      if (left() > 1) {
        memory[out] = code & 0xff;
        out++;
      }
    };
    while (memory[cursor] !== 0) {
      const code = memory[cursor++];
      if (code !== 0x25) {
        putc(code);
        continue;
      }
      let zero = false;
      if (memory[cursor] === 0x30) {
        zero = true;
        cursor++;
      }
      let width = 0;
      while (memory[cursor] >= 0x30 && memory[cursor] <= 0x39) {
        width = width * 10 + (memory[cursor++] - 0x30);
      }
      const kind = memory[cursor++];
      if (kind === 0x63) {
        putc(value);
      } else if (kind === 0x64) {
        for (const digit of String(value)) putc(digit.charCodeAt(0));
      } else if (kind === 0x78) {
        const text = (value >>> 0).toString(16);
        for (const digit of zero ? text.padStart(width, '0') : text) putc(digit.charCodeAt(0));
      } else if (kind === 0x6c) {
        cursor++; // `%ld` — the length modifier changes nothing here
        for (const digit of String(value)) putc(digit.charCodeAt(0));
      } else {
        throw new Error(`the Zeta module asked snprintf for %${String.fromCharCode(kind)}, which is not implemented`);
      }
    }
    if (left() > 0) memory[out] = 0;
    return BigInt(out - bufPtr);
  };
}

/**
 * Imports for the module: `wasm-ld --allow-undefined` turns every symbol the translator could not
 * resolve into a JS import. The seed path needs none of them, so an import that is *reached* means
 * the module took a path nobody expects — fail loudly instead of returning a stub's `0`.
 */
function stubImports(module: WebAssembly.Module): WebAssembly.Imports {
  const imports: Record<string, Record<string, unknown>> = {};
  for (const entry of WebAssembly.Module.imports(module)) {
    const namespace = (imports[entry.module] ??= {});
    if (entry.kind === 'function') {
      if (entry.module === 'env' && entry.name === 'snprintf') {
        namespace[entry.name] = snprintfImport();
        continue;
      }
      namespace[entry.name] = (): never => {
        throw new Error(`the Zeta module called ${entry.module}.${entry.name}, which the browser does not provide`);
      };
    } else if (entry.kind === 'global') {
      namespace[entry.name] = new WebAssembly.Global({ value: 'i64' }, 0n);
    } else if (entry.kind === 'table') {
      namespace[entry.name] = new WebAssembly.Table({ initial: 0, element: 'anyfunc' });
    } else {
      namespace[entry.name] = new WebAssembly.Memory({ initial: 1 });
    }
  }
  return imports as WebAssembly.Imports;
}

async function load(): Promise<ZetaExports> {
  if (pending) return pending;

  pending = (async () => {
    const url = new URL('zeta/keypair_generator.wasm', document.baseURI).href;
    const response = await fetch(url);
    if (!response.ok) {
      throw new ZetaUnavailable(
        `the Zeta module is missing (${response.status} ${response.statusText}). ` +
          'Build it with `npm run keypair:module:zeta`, or start the app with `npm run keypair:web:dev:zeta`.',
      );
    }
    const module = await WebAssembly.compile(await response.arrayBuffer());
    const instance = await WebAssembly.instantiate(module, stubImports(module));
    const exports = instance.exports as unknown as ZetaExports;
    memoryHolder.memory = exports.memory;
    return exports;
  })().catch(error => {
    pending = null;
    throw error instanceof Error ? error : new Error(String(error));
  });

  return pending;
}

/**
 * The BIP-39 seed of a phrase, 64 bytes, computed by Zeta.
 *
 * Both inputs are normalised here, exactly as `core-rust/src/bip39.rs` does it (NFKD, lower case,
 * single spaces) — Zeta carries no Unicode tables, and a difference of one byte in the sentence is a
 * different wallet.
 *
 * @throws {ZetaUnavailable} when the module is absent or cannot be instantiated.
 * @throws {Error} when the module refuses an input.
 */
export async function bip39Seed(mnemonic: string, passphrase: string): Promise<Uint8Array> {
  const phrase = new TextEncoder().encode(mnemonic.normalize('NFKD').trim().toLowerCase().split(/\s+/u).join(' '));
  const pass = new TextEncoder().encode(passphrase.normalize('NFKD'));

  if (!phrase.length) {
    phrase.fill(0);
    pass.fill(0);
    throw new Error('the seed phrase is empty');
  }

  const exports = await load();
  exports.zeta_arena_reset();

  const phrasePtr = alloc(exports, phrase.length);
  const passPtr = alloc(exports, Math.max(pass.length, 1));
  const outPtr = alloc(exports, 64);
  const memory = new Uint8Array(exports.memory.buffer);

  try {
    memory.set(phrase, phrasePtr);
    memory.set(pass, passPtr);
    const status = Number(
      exports.mz_bip39_seed(
        BigInt(phrasePtr),
        BigInt(phrase.length),
        BigInt(passPtr),
        BigInt(pass.length),
        BigInt(outPtr),
      ),
    );
    if (status !== 0) {
      throw new Error(`Zeta refused the phrase: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
    }
    return memory.slice(outPtr, outPtr + 64);
  } finally {
    memory.fill(0, phrasePtr, phrasePtr + phrase.length);
    memory.fill(0, passPtr, passPtr + Math.max(pass.length, 1));
    memory.fill(0, outPtr, outPtr + 64);
    wipeArena(exports);
    phrase.fill(0);
    pass.fill(0);
  }
}

/** The same seed as lower-case hex — what the Rust side takes (`deriveFromSeed`). */
export async function bip39SeedHex(mnemonic: string, passphrase: string): Promise<string> {
  const seed = await bip39Seed(mnemonic, passphrase);
  try {
    return Array.from(seed, byte => byte.toString(16).padStart(2, '0')).join('');
  } finally {
    seed.fill(0);
  }
}

/**
 * The compressed public key at `path`, derived **by Zeta** from a seed.
 *
 * `path` is a concrete path (`m/44'/0'/0'/0/0`, `'`, `h` and `H` all mean hardened); a range or a
 * `[…]` child has to be flattened by the caller first — this module refuses what it cannot walk
 * exactly, rather than deriving the nearest thing.
 *
 * @throws {Error} when the module refuses the seed or the path.
 */
export async function derivePublicKeyHex(seedHex: string, path: string): Promise<string> {
  const seedBytes = new TextEncoder().encode(seedHex);
  const pathBytes = new TextEncoder().encode(path);
  try {
    const exports = await load();
    requireExport(exports, 'mz_derive_pubkey');
    exports.zeta_arena_reset();

    const seedPtr = alloc(exports, seedBytes.length);
    const pathPtr = alloc(exports, pathBytes.length);
    const outPtr = alloc(exports, 33);
    const memory = new Uint8Array(exports.memory.buffer);

    try {
      memory.set(seedBytes, seedPtr);
      memory.set(pathBytes, pathPtr);
      const status = Number(
        exports.mz_derive_pubkey(
          BigInt(seedPtr),
          BigInt(seedBytes.length),
          BigInt(pathPtr),
          BigInt(pathBytes.length),
          BigInt(outPtr),
        ),
      );
      if (status !== 0) {
        throw new Error(`Zeta refused the path ${path}: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
      }
      return Array.from(memory.slice(outPtr, outPtr + 33), byte => byte.toString(16).padStart(2, '0')).join('');
    } finally {
      memory.fill(0, seedPtr, seedPtr + seedBytes.length);
      memory.fill(0, outPtr, outPtr + 33);
      wipeArena(exports);
    }
  } finally {
    seedBytes.fill(0);
  }
}

/**
 * The whole key record at `path`, derived **by Zeta** from a seed: `xprv`, `xpub`, `address`,
 * `publickey`, `depth`, `fparent`, `fpmaster`.
 *
 * Zeta builds the Base58 strings itself (`xprv_serialize`, `b58_encode82`,
 * `public_key_address`), so nothing here formats a key — the caller's job is to compare the fields
 * with Rust and refuse on any difference.
 *
 * @throws {Error} when the module refuses the seed, the path or the output size.
 */
export async function deriveKeyRecord(seedHex: string, path: string, net: number): Promise<Record<string, string>> {
  const seedBytes = new TextEncoder().encode(seedHex);
  const pathBytes = new TextEncoder().encode(path);
  try {
    const exports = await load();
    requireExport(exports, 'mz_derive_key');
    exports.zeta_arena_reset();

    const seedPtr = alloc(exports, seedBytes.length);
    const pathPtr = alloc(exports, pathBytes.length);
    const outCap = 512;
    const outPtr = alloc(exports, outCap);
    const memory = new Uint8Array(exports.memory.buffer);

    try {
      memory.set(seedBytes, seedPtr);
      memory.set(pathBytes, pathPtr);
      const status = Number(
        exports.mz_derive_key(
          BigInt(seedPtr),
          BigInt(seedBytes.length),
          BigInt(pathPtr),
          BigInt(pathBytes.length),
          BigInt(net),
          BigInt(outPtr),
          BigInt(outCap),
        ),
      );
      if (status !== 0) {
        throw new Error(`Zeta refused the path ${path}: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
      }
      let end = outPtr;
      while (end < outPtr + outCap && memory[end] !== 0) end++;
      const text = new TextDecoder().decode(memory.slice(outPtr, end));
      const record: Record<string, string> = {};
      for (const line of text.split('\n')) {
        if (!line) continue;
        const separator = line.indexOf('=');
        if (separator < 1) throw new Error('the Zeta record is not "key=value" text');
        record[line.slice(0, separator)] = line.slice(separator + 1);
      }
      return record;
    } finally {
      memory.fill(0, seedPtr, seedPtr + seedBytes.length);
      memory.fill(0, outPtr, outPtr + outCap);
      wipeArena(exports);
    }
  } finally {
    seedBytes.fill(0);
  }
}

/**
 * The BRC-42 / BRC-29 payment key, derived **by Zeta**: `shared`, `tweak`, `ipk`, `iaddr`, `pubkey`,
 * `address`, `caddr`.
 *
 * The **invoice text is passed in**, not composed here: `2-<level>-<protocol>-<prefix> <suffix>` versus
 * `prefix/suffix` is policy, and the host already knows which one the user picked. Zeta only hashes.
 *
 * @throws {Error} when the module refuses the seed, the path, the counterparty key or the buffer.
 */
export async function deriveEcdhRecord(
  seedHex: string,
  path: string,
  counterpartyHex: string,
  invoice: string,
  net: number,
): Promise<Record<string, string>> {
  const seedBytes = new TextEncoder().encode(seedHex);
  const pathBytes = new TextEncoder().encode(path);
  const invoiceBytes = new TextEncoder().encode(invoice);
  const cpBytes = new Uint8Array(33);
  for (let i = 0; i < 33; i++) {
    cpBytes[i] = Number.parseInt(counterpartyHex.slice(2 * i, 2 * i + 2), 16);
  }
  try {
    const exports = await load();
    requireExport(exports, 'mz_ecdh');
    exports.zeta_arena_reset();

    const seedPtr = alloc(exports, seedBytes.length);
    const pathPtr = alloc(exports, pathBytes.length);
    const cpPtr = alloc(exports, 33);
    const invPtr = alloc(exports, invoiceBytes.length);
    const outCap = 512;
    const outPtr = alloc(exports, outCap);
    const memory = new Uint8Array(exports.memory.buffer);

    try {
      memory.set(seedBytes, seedPtr);
      memory.set(pathBytes, pathPtr);
      memory.set(cpBytes, cpPtr);
      memory.set(invoiceBytes, invPtr);
      const status = Number(
        exports.mz_ecdh(
          BigInt(seedPtr),
          BigInt(seedBytes.length),
          BigInt(pathPtr),
          BigInt(pathBytes.length),
          BigInt(cpPtr),
          BigInt(invPtr),
          BigInt(invoiceBytes.length),
          BigInt(net),
          BigInt(outPtr),
          BigInt(outCap),
        ),
      );
      if (status !== 0) {
        throw new Error(`Zeta refused the payment key: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
      }
      let end = outPtr;
      while (end < outPtr + outCap && memory[end] !== 0) end++;
      const text = new TextDecoder().decode(memory.slice(outPtr, end));
      const record: Record<string, string> = {};
      for (const line of text.split('\n')) {
        if (!line) continue;
        const separator = line.indexOf('=');
        if (separator < 1) throw new Error('the Zeta record is not "key=value" text');
        record[line.slice(0, separator)] = line.slice(separator + 1);
      }
      return record;
    } finally {
      memory.fill(0, seedPtr, seedPtr + seedBytes.length);
      memory.fill(0, cpPtr, cpPtr + 33);
      memory.fill(0, outPtr, outPtr + outCap);
    }
  } finally {
    seedBytes.fill(0);
    cpBytes.fill(0);
  }
}

/** One row of a suffix scan as the module writes it. */
export interface ZetaScanRow {
  index: number;
  nonceAddress: string;
  publicKey: string;
  address: string;
}

/**
 * The suffix scan through `mz_ecdh_range` — one payment address per suffix, which is how a lost
 * payment is recovered.
 *
 * `template` is the **composed invoice with `{i}` left in it** (`0o-to-1o/[{i}]`,
 * `2-3241645161d8-…/ord-{i}`). The wording stays policy and lives in the caller, as with
 * `mz_ecdh`; the difference is that 2 000 finished invoices would be 2 000 buffers for one
 * derivation loop, so the module substitutes the index.
 *
 * `nonceAddress` is always derived (the key in slot `<nonceBasePath>/2/<index>`) — whether the row
 * shows it is the caller's rule, see `suffixIsIndex` in `keypair-api.ts`.
 *
 * @throws {Error} when the module refuses the seed, the path, the template or the row range.
 */
export async function deriveEcdhRangeRecord(
  seedHex: string,
  path: string,
  counterpartyHex: string,
  template: string,
  nonceBasePath: string,
  first: number,
  count: number,
  net: number,
): Promise<ZetaScanRow[]> {
  const seedBytes = new TextEncoder().encode(seedHex);
  const pathBytes = new TextEncoder().encode(path);
  const templateBytes = new TextEncoder().encode(template);
  const nonceBytes = new TextEncoder().encode(nonceBasePath);
  const cpBytes = new Uint8Array(33);
  for (let i = 0; i < 33; i++) {
    cpBytes[i] = Number.parseInt(counterpartyHex.slice(2 * i, 2 * i + 2), 16);
  }
  // A row is `index|address|pubkey|address\n` — 160 bytes covers it; the cap is per call, so a
  // 2 000-row scan asks for ~320 kB from the bump allocator and gives it back with the arena wipe.
  const outCap = count * 200 + 64;
  try {
    const exports = await load();
    requireExport(exports, 'mz_ecdh_range');
    exports.zeta_arena_reset();

    const seedPtr = alloc(exports, seedBytes.length);
    const pathPtr = alloc(exports, pathBytes.length);
    const cpPtr = alloc(exports, 33);
    const tplPtr = alloc(exports, templateBytes.length);
    const noncePtr = alloc(exports, nonceBytes.length);
    const outPtr = alloc(exports, outCap);
    const memory = new Uint8Array(exports.memory.buffer);

    try {
      memory.set(seedBytes, seedPtr);
      memory.set(pathBytes, pathPtr);
      memory.set(cpBytes, cpPtr);
      memory.set(templateBytes, tplPtr);
      memory.set(nonceBytes, noncePtr);
      const status = Number(
        exports.mz_ecdh_range(
          BigInt(seedPtr),
          BigInt(seedBytes.length),
          BigInt(pathPtr),
          BigInt(pathBytes.length),
          BigInt(cpPtr),
          BigInt(tplPtr),
          BigInt(templateBytes.length),
          BigInt(noncePtr),
          BigInt(nonceBytes.length),
          BigInt(first),
          BigInt(count),
          BigInt(net),
          BigInt(outPtr),
          BigInt(outCap),
        ),
      );
      if (status !== 0) {
        throw new Error(`Zeta refused the suffix scan: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
      }
      let end = outPtr;
      while (end < outPtr + outCap && memory[end] !== 0) end++;
      const text = new TextDecoder().decode(memory.slice(outPtr, end));
      return text
        .split('\n')
        .filter(Boolean)
        .map(line => {
          const [index, nonceAddress, publicKey, address] = line.split('|');
          if (!index || !publicKey || !address)
            throw new Error('the Zeta scan row is not "index|nonce|pubkey|address" text');
          return { index: Number(index), nonceAddress, publicKey, address };
        });
    } finally {
      memory.fill(0, seedPtr, seedPtr + seedBytes.length);
      memory.fill(0, cpPtr, cpPtr + 33);
      memory.fill(0, outPtr, outPtr + outCap);
    }
  } finally {
    seedBytes.fill(0);
    cpBytes.fill(0);
  }
}

/**
 * maps each index through the list it holds, so an official list and a custom file take the same
 * path. `entropy` must be 16, 20, 24, 28 or 32 bytes.
 */
export async function indicesFromEntropy(entropy: Uint8Array): Promise<number[]> {
  if (![16, 20, 24, 28, 32].includes(entropy.length)) {
    throw new Error(`BIP-39 entropy is 16/20/24/28/32 bytes, got ${entropy.length}`);
  }
  const exports = await load();
  exports.zeta_arena_reset();

  const entPtr = alloc(exports, entropy.length);
  const outPtr = alloc(exports, 2 * 24);
  const memory = new Uint8Array(exports.memory.buffer);
  const words = (entropy.length * 3) / 4;

  try {
    memory.set(entropy, entPtr);
    const status = Number(exports.mz_bip39_entropy_to_indices(BigInt(entPtr), BigInt(entropy.length), BigInt(outPtr)));
    if (status !== 0) {
      throw new Error(`Zeta refused the entropy: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
    }
    const indices: number[] = [];
    for (let i = 0; i < words; i++) {
      indices.push((memory[outPtr + 2 * i] << 8) | memory[outPtr + 2 * i + 1]);
    }
    return indices;
  } finally {
    memory.fill(0, entPtr, entPtr + entropy.length);
    memory.fill(0, outPtr, outPtr + 2 * 24);
    wipeArena(exports);
  }
}

/**
 * Checks the BIP-39 checksum of an index list (the caller mapped its words), computed by Zeta.
 * `true` means the list is consistent — the same answer the Rust validation gives.
 */
export async function checksumMatches(indices: readonly number[]): Promise<boolean> {
  if (indices.length % 3 !== 0 || indices.length < 12 || indices.length > 24) {
    throw new Error(`a BIP-39 phrase has 12/15/18/21/24 words, got ${indices.length}`);
  }
  const exports = await load();
  exports.zeta_arena_reset();

  const idxPtr = alloc(exports, 2 * indices.length);
  const memory = new Uint8Array(exports.memory.buffer);
  try {
    indices.forEach((index, i) => {
      memory[idxPtr + 2 * i] = (index >> 8) & 0xff;
      memory[idxPtr + 2 * i + 1] = index & 0xff;
    });
    const status = Number(exports.mz_bip39_check_indices(BigInt(idxPtr), BigInt(indices.length)));
    if (status === 0) return true;
    if (status === 3) return false;
    throw new Error(`Zeta refused the indices: ${STATUS_MESSAGES[status] ?? `status ${status}`}`);
  } finally {
    memory.fill(0, idxPtr, idxPtr + 2 * indices.length);
    wipeArena(exports);
  }
}
