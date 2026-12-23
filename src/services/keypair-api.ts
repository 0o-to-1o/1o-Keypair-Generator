/**
 * The only bridge to the cryptography. Every number and every key on screen comes through one
 * of two transports — the UI never derives, hashes or invents anything:
 *
 * * **desktop / Android** — `invoke` into the Tauri shell (`src-tauri/src/commands.rs`),
 * * **browser** — the same API compiled to WebAssembly (`wasm/`, loaded from `/wasm/`).
 *
 * Both answer the *same* payloads (`keypair_generator_core::api`), so a browser and an installed
 * build cannot drift apart: only `invoke('…')` versus `call('…', json)` differs.
 */
import { invoke } from '@tauri-apps/api/core';
import { bip39SeedHex, deriveEcdhRangeRecord, deriveEcdhRecord, deriveKeyRecord } from './zeta-backend.ts';

export type Network = 'mainnet' | 'testnet';
export type ExportFormat = 'HD' | 'NON-HD' | 'vault';
export type EntropyMethod = 'system' | 'dice' | 'coin' | 'mouse' | 'hex';
export type EntropyMode = 'mix' | 'replace';
export type MnemonicLanguage =
  | 'english'
  | 'czech'
  | 'spanish'
  | 'french'
  | 'italian'
  | 'japanese'
  | 'korean'
  | 'portuguese'
  | 'chinese_simplified'
  | 'chinese_traditional';

export interface EntropyRequest {
  method: EntropyMethod;
  mode: EntropyMode;
  payload: string;
}

export interface GeneratedMnemonic {
  mnemonic: string;
  words: string[];
  entropyHex: string;
  source: string;
  userBits: number;
  wordCount: number;
  language: MnemonicLanguage;
}

export interface MnemonicValidation {
  valid: boolean;
  wordCount: number;
  error: string | null;
  entropyHex: string | null;
  language: MnemonicLanguage | null;
  checksumVerified: boolean;
}

export interface DerivedKey {
  path: string;
  xprv: string;
  xpub: string;
  address: string;
  publicKey: string;
  masterFingerprint: string;
  depth: number;
  network: Network;
}

export interface BackupOutput {
  json: string;
  fileName: string;
}

/**
 * A parsed `0o.card-backup` v1 file. The summary fields carry no key material; `mnemonic` and
 * `keyString` do — they exist because the app has to derive from what it imports.
 */
export interface ImportedBackup {
  schema: string;
  version: number;
  created: string | null;
  network: Network;
  format: ExportFormat;
  cardKeys: string[];
  cardName: string;
  paymail: string;
  /** `extended_derivationpath` as written — brackets included. */
  derivationPath: string | null;
  /** The same path as one the form can use (`m/44'/0'/0'/`). */
  path: string | null;
  childCount: number;
  hasMnemonic: boolean;
  hasExtendedPrivateKey: boolean;
  /** `identifier.mnemonic` — secret, absent in a watch-only file. */
  mnemonic: string | null;
  /** `extended_children[0].key_string` — an xprv in an HD file, an xpub in a NON-HD one. */
  keyString: string | null;
  keyIsPrivate: boolean;
  warnings: string[];
}

/** One scan point of a bracket range: `type/index` plus the address it controls. */
export interface RangeAddress {
  path: string;
  pathType: number;
  index: number;
  address: string;
  publicKey: string;
}

/** The listing of a `[…]` scan range. */
export interface RangeAddresses {
  /** The path the range hangs on (`m/44'/0'/0'/`). */
  base: string;
  addresses: RangeAddress[];
  /** How many points the range names in total — `addresses` may be capped. */
  total: number;
  limit: number;
}

export interface RangeRequest extends CommonRequest {
  /** How many rows to derive; the core clamps it to its own maximum. */
  limit?: number;
}

/** BRC-42 / BKDS result: a key shared with a counterparty through an invoice. */
export interface EcdhDerived {
  invoice: string;
  sharedSecret: string;
  tweak: string;
  identityWif: string;
  identityPublicKey: string;
  identityAddress: string;
  privateKeyWif: string;
  publicKey: string;
  address: string;
  counterpartyPublicKey: string;
  counterpartyAddress: string;
  network: Network;
}

export interface EcdhRequest extends CommonRequest {
  counterpartyPublicKey: string;
  securityLevel: number;
  protocolId: string;
  prefix: string;
  suffix: string;
  /**
   * Optional segment 3, appended after the base invoice (`prefix/suffix/<random>`). A value
   * nobody can re-derive — once it is lost the address is lost. Empty/omitted = not there, so an
   * invoice never changes just because the option exists.
   *
   * There is deliberately no further segment: both sides must hash the same bytes, so a string
   * only one side knows would derive two different addresses (and withholding it would take the
   * spending key away from the recipient).
   */
  random?: string;
  /** `brc29` (default) hashes `2-<level>-<protocol>-<prefix> <suffix>`, `raw` hashes `prefix/suffix`. */
  invoiceFormat?: 'brc29' | 'raw';
}

/** One row of a suffix scan: the suffix that was built, its invoice and the address it controls. */
export interface EcdhAddressEntry {
  index: number;
  suffix: string;
  invoice: string;
  /** Address of the nonce key at `<nonceBasePath>/2/<index>` — the input side of the row. */
  nonceAddress: string;
  address: string;
  publicKey: string;
  privateKeyWif: string;
}

/** The listing of a suffix scan — the recovery side of BRC-42. */
export interface EcdhRangeAddresses {
  prefix: string;
  suffixTemplate: string;
  protocolId: string;
  securityLevel: number;
  /** Identity PKI path the nonce addresses hang under — type index 2 is appended. */
  nonceBasePath: string;
  identityPublicKey: string;
  counterpartyPublicKey: string;
  entries: EcdhAddressEntry[];
  /** How many rows were asked for before the core's cap. */
  total: number;
  limit: number;
}

export interface EcdhRangeRequest extends CommonRequest {
  counterpartyPublicKey: string;
  securityLevel: number;
  protocolId: string;
  prefix: string;
  /** `{i}` is replaced with the row index; without it the placeholder is appended. */
  suffixTemplate: string;
  /** Same optional random segment as the single derivation — the suffix stays the index. */
  random?: string;
  from: number;
  count: number;
  /** Same choice as the single derivation — mixing the two would silently split a sweep. */
  invoiceFormat?: 'brc29' | 'raw';
  /** Identity PKI path; empty = `path` (the identity path; type index 2 is appended). */
  nonceBasePath?: string;
}

export interface AppInfo {
  appVersion: string;
  coreVersion: string;
  backupSchema: string;
  backupVersion: number;
}

/**
 * The screen-capture guard. `supported` is false wherever the platform has no such switch (a
 * browser tab, Android's `FLAG_SECURE`, Linux/GTK) — the toolbar then offers no button at all.
 */
export interface CaptureStatus {
  supported: boolean;
  /** `true` while the window is hidden from screen capture and screenshots. */
  protected: boolean;
}

interface CommonRequest {
  mnemonic: string;
  passphrase: string;
  path: string;
  /** Reference path for a relative `path` (`path/0/0/`) — ignored when `path` is absolute. */
  basePath?: string;
  /** Interpret a `[…]` scan range (`m/44'/0'/0'/[0:0;1:0]`) instead of dropping it. */
  bracketChild?: boolean;
  network: Network;
}

/** True only inside the Tauri shell — everything else runs on the WebAssembly module. */
export function isShellAvailable(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/**
 * Which implementation derives.
 *
 * `rust` and `zeta` are **both** product paths: every target ships twice (`…-rust`, `…-zeta`), and
 * the switch is baked in at build time (`VITE_KEYPAIR_BACKEND`, set by `scripts/with-backend.mjs` —
 * e.g. `npm run keypair:desktop:portable:zeta`). On `zeta` the seed, the key record and the payment
 * keys come from the Zeta module, and every value is compared with the Rust one before it is shown.
 */
export type SeedBackend = 'rust' | 'zeta';

export function seedBackend(): SeedBackend {
  return import.meta.env.VITE_KEYPAIR_BACKEND === 'zeta' ? 'zeta' : 'rust';
}

/** The request a seed-based derivation takes — everything but the phrase. */
interface SeedRequest {
  seedHex: string;
  path: string;
  basePath?: string;
  bracketChild?: boolean;
  network: Network;
}

/** A seed-based range listing: the same scan, from an already hashed seed. */
interface SeedRangeRequest extends SeedRequest {
  limit?: number;
}

// --- transport ------------------------------------------------------------------------------

interface Backend {
  generate(wordCount: number, language: MnemonicLanguage, entropy: EntropyRequest): Promise<GeneratedMnemonic>;
  validate(mnemonic: string, customWordlist?: readonly string[]): Promise<MnemonicValidation>;
  derive(request: CommonRequest): Promise<DerivedKey>;
  /** The same key from a seed another backend hashed (the Zeta backend). */
  deriveFromSeed(request: SeedRequest): Promise<DerivedKey>;
  deriveRange(request: RangeRequest): Promise<RangeAddresses>;
  deriveRangeFromSeed(request: SeedRangeRequest): Promise<RangeAddresses>;
  deriveEcdh(request: EcdhRequest): Promise<EcdhDerived>;
  deriveEcdhRange(request: EcdhRangeRequest): Promise<EcdhRangeAddresses>;
  buildBackup(request: CommonRequest & { format: ExportFormat }): Promise<BackupOutput>;
  /** Reads a `0o.card-backup` v1 file — parsing and validation happen in the core. */
  importBackup(json: string): Promise<ImportedBackup>;
  /** Shell only: the native open dialog. `null` when the user cancelled. */
  openBackupFile(): Promise<string | null>;
  save(fileName: string, contents: string): Promise<string | null>;
  appInfo(): Promise<AppInfo>;
  estimateBits(method: EntropyMethod, payload: string): Promise<number>;
  /** Shell only in practice: the browser and Android answer `supported: false`. */
  captureStatus(): Promise<CaptureStatus>;
  setCaptureProtection(protectedState: boolean): Promise<CaptureStatus>;
  /** The language chosen in the Windows installer — `null` where there is no installer. */
  installedLanguage(): Promise<string | null>;
}

const tauriBackend: Backend = {
  generate: (wordCount, language, entropy) =>
    invoke('generate_mnemonic', { request: { wordCount, language, entropy } }),
  validate: (mnemonic, customWordlist) => invoke('validate_mnemonic', { request: { mnemonic, customWordlist } }),
  derive: request => invoke('derive_keypair', { request }),
  deriveFromSeed: request => invoke('derive_keypair_from_seed', { request }),
  deriveRange: request => invoke('derive_range', { request }),
  deriveRangeFromSeed: request => invoke('derive_range_from_seed', { request }),
  deriveEcdh: request => invoke('derive_ecdh', { request }),
  deriveEcdhRange: request => invoke('derive_ecdh_range', { request }),
  buildBackup: request => invoke('build_backup', { request }),
  importBackup: json => invoke('import_backup', { request: { json } }),
  openBackupFile: () => invoke('open_backup_file'),
  save: (fileName, contents) => invoke('save_backup', { request: { fileName, contents } }),
  appInfo: () => invoke('app_info'),
  estimateBits: (method, payload) => invoke('entropy_estimate', { method, payload }),
  captureStatus: () => invoke('capture_status'),
  setCaptureProtection: protectedState => invoke('set_capture_protection', { protected: protectedState }),
  installedLanguage: () => invoke<string | null>('installed_language'),
};

/**
 * The generated module: `default` initialises the WASM (it is fetched next to the JS file),
 * `call` is the JSON-in/JSON-out API of `keypair_generator_core::api`.
 */
interface WasmModule {
  default(input?: unknown): Promise<unknown>;
  call(operation: string, payload: string): string;
  operations(): string;
  version(): string;
}

let wasmModule: Promise<WasmModule> | null = null;

/** Loads `/wasm/keypair_generator_wasm.js` once — built by `npm run wasm:build`. */
function loadWasm(): Promise<WasmModule> {
  if (wasmModule) return wasmModule;

  wasmModule = (async () => {
    const url = new URL('wasm/keypair_generator_wasm.js', document.baseURI).href;
    const module = (await import(/* @vite-ignore */ url)) as WasmModule;
    await module.default();
    return module;
  })().catch(error => {
    wasmModule = null;
    throw new Error(`the WebAssembly backend is missing (${String(error)}). Build it with \`npm run wasm:build\`.`);
  });

  return wasmModule;
}

/** `call()` throws a `JsError`; turn it into a message the UI can render. */
async function wasmCall<T>(operation: string, payload: unknown): Promise<T> {
  const module = await loadWasm();
  try {
    return JSON.parse(module.call(operation, JSON.stringify(payload))) as T;
  } catch (error) {
    throw new Error(error instanceof Error ? error.message : String(error));
  }
}

/** `YYYY-MM-DDTHH-MM-SS` in local time — the same shape the shell's `chrono` produces. */
function localStamp(): string {
  const now = new Date();
  const pad = (value: number) => String(value).padStart(2, '0');
  return (
    `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}` +
    `T${pad(now.getHours())}-${pad(now.getMinutes())}-${pad(now.getSeconds())}`
  );
}

const wasmBackend: Backend = {
  generate: (wordCount, language, entropy) => wasmCall('generate', { wordCount, language, entropy }),
  validate: (mnemonic, customWordlist) => wasmCall('validate', { mnemonic, customWordlist }),
  derive: request => wasmCall('derive', request),
  deriveFromSeed: request => wasmCall('derive_from_seed', request),
  deriveRange: request => wasmCall('derive_range', request),
  deriveRangeFromSeed: request => wasmCall('derive_range_from_seed', request),
  deriveEcdh: request => wasmCall('derive_ecdh', request),
  deriveEcdhRange: request => wasmCall('derive_ecdh_range', request),
  buildBackup: request =>
    wasmCall('build_backup', { ...request, stamp: localStamp(), created: new Date().toISOString() }),
  importBackup: json => wasmCall('import_backup', { json }),

  /**
   * A browser has no native dialog: a hidden `<input type="file">` is the picker. `cancel` (the
   * browser's own event) resolves `null`, so a dismissed dialog does not leave a pending promise.
   */
  openBackupFile() {
    return new Promise<string | null>(resolve => {
      const input = document.createElement('input');
      input.type = 'file';
      input.accept = '.json,application/json';
      input.style.display = 'none';
      const finish = (value: string | null) => {
        input.remove();
        resolve(value);
      };
      input.addEventListener('change', () => {
        const file = input.files?.[0];
        if (!file) {
          finish(null);
          return;
        }
        file.text().then(finish, () => finish(null));
      });
      input.addEventListener('cancel', () => finish(null));
      document.body.appendChild(input);
      input.click();
    });
  },

  // A browser has no save dialog: hand the file to the download machinery. There is nothing
  // to cancel, so the resolved value is the name the browser used.
  async save(fileName, contents) {
    const url = URL.createObjectURL(new Blob([contents], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    return fileName;
  },

  appInfo: async () => {
    const module = await loadWasm();
    const version = module.version();
    return {
      appVersion: version,
      coreVersion: version,
      backupSchema: '0o.card-backup',
      backupVersion: 1,
    };
  },

  estimateBits: (method, payload) => wasmCall('entropy_estimate', { method, payload }),

  // A browser tab and a phone cannot exclude themselves from a recording: no button, no lie.
  captureStatus: async () => ({ supported: false, protected: false }),
  setCaptureProtection: async () => ({ supported: false, protected: false }),

  // No installer runs in a browser, so there is no language choice to inherit.
  installedLanguage: async () => null,
};

let resolved: Backend | null = null;

/** The transport this build runs on — decided once, not per call. */
export function backend(): Backend {
  if (!resolved) resolved = isShellAvailable() ? tauriBackend : wasmBackend;
  return resolved;
}

/**
 * The seed-based route. On `zeta` the phrase is hashed **and** the whole key record is derived by
 * Zeta (`mz_bip39_seed`, `mz_derive_key`); Rust derives the same thing and the two are compared
 * field by field. A disagreement throws instead of showing a plausible key. There is no silent
 * fallback — a missing module is reported as such (`npm run zeta:wasm`).
 */
async function deriveThroughSeed(request: CommonRequest, seed: string): Promise<DerivedKey> {
  const fromRust = await backend().derive(request);
  const record = await deriveKeyRecord(seed, fromRust.path, request.network === 'testnet' ? 1 : 0);

  const fromZeta: DerivedKey = {
    path: fromRust.path,
    xprv: record.xprv ?? '',
    xpub: record.xpub ?? '',
    address: record.address ?? '',
    publicKey: record.publickey ?? '',
    masterFingerprint: record.fpmaster ?? '',
    depth: Number(record.depth ?? '0'),
    network: request.network,
  };

  // Compare before anything reaches the page. The xprv is a secret, so a mismatch names the field
  // and the path — never the expected and the actual value.
  const differs = (name: string, left: string | number, right: string | number): void => {
    if (String(left).toLowerCase() === String(right).toLowerCase()) return;
    throw new Error(
      `Zeta and Rust derive a different ${name} at ${fromRust.path}. Refusing to show a key from either side.`,
    );
  };
  differs('xprv', fromZeta.xprv, fromRust.xprv);
  differs('xpub', fromZeta.xpub, fromRust.xpub);
  differs('address', fromZeta.address, fromRust.address);
  differs('public key', fromZeta.publicKey, fromRust.publicKey);
  differs('depth', fromZeta.depth, fromRust.depth);
  differs('master fingerprint', fromZeta.masterFingerprint, fromRust.masterFingerprint);

  return fromZeta;
}

/**
 * The composed invoice with `{i}` still in it — the template `mz_ecdh_range` substitutes into.
 *
 * Mirrors `compose_invoice` / `compose_raw_invoice` / `with_extras` in `core-rust/src/ecdh.rs`; the
 * wording is policy and therefore stays on this side, exactly as it does for `deriveEcdh`. A drift
 * between the two cannot go unnoticed: every row's invoice is compared with Rust's.
 */
function invoiceTemplate(request: EcdhRangeRequest, suffixTemplate: string): string {
  const prefix = request.prefix.trim();
  const suffix = suffixTemplate.trim();
  let invoice: string;
  if ((request.invoiceFormat ?? 'brc29') === 'raw') {
    invoice = prefix === '' ? suffix : `${prefix}/${suffix}`;
  } else {
    const keyId = [prefix, suffix].filter(part => part !== '').join(' ');
    invoice = `${request.securityLevel}-${request.protocolId.trim()}-${keyId}`;
  }
  const random = (request.random ?? '').trim();
  return random === '' ? invoice : `${invoice}/${random}`;
}

/** The invoice of one row: `{i}` → index (the random segment is already part of the template). */
function suffixInvoice(template: string, index: number): string {
  return template.split('{i}').join(String(index));
}

/**
 * `true` when the suffix carries nothing but the index (`7`, `[7]`) — the rule of
 * `suffix_is_index` in `core-rust/src/ecdh.rs`. Only then is the suffix the nonce itself, and only
 * then does the row's nonce address mean anything: Zeta derives it for every row, this decides
 * whether it is shown.
 */
function suffixIsIndex(suffix: string, index: number): boolean {
  const bare = suffix.trim().replace(/^\[+/, '').replace(/\]+$/, '');
  return bare === String(index);
}

async function deriveRangeThroughSeed(request: RangeRequest, seed: string): Promise<RangeAddresses> {
  const seedRequest: SeedRangeRequest = {
    seedHex: seed,
    path: request.path,
    basePath: request.basePath,
    network: request.network,
    limit: request.limit,
  };
  const fromZeta = await backend().deriveRangeFromSeed(seedRequest);
  const fromRust = await backend().deriveRange(request);
  if (fromZeta.addresses.length !== fromRust.addresses.length) {
    throw new Error('the Zeta seed produced a different number of scan rows than Rust');
  }
  for (const [index, row] of fromZeta.addresses.entries()) {
    if (row.address !== fromRust.addresses[index]?.address) {
      throw new Error(
        `the Zeta seed and the Rust seed disagree on scan row ${index} ` +
          `(${row.address} vs ${fromRust.addresses[index]?.address})`,
      );
    }
  }

  // Every row through the full Zeta record as well: the seed path above only proves that the *seed*
  // is right, this proves `xprv`/`xpub`/address per row. The scan is capped, so the cost is bounded —
  // the row count is what `limit` says, and a derivation is ~1 ms.
  for (const row of fromRust.addresses) {
    const record = await deriveKeyRecord(seed, row.path, request.network === 'testnet' ? 1 : 0);
    if ((record.address ?? '').toLowerCase() !== row.address.toLowerCase()) {
      throw new Error(
        `Zeta and Rust derive a different address at ${row.path}. Refusing to show a key from either side.`,
      );
    }
  }
  return fromZeta;
}

export const api = {
  generate(wordCount: number, language: MnemonicLanguage, entropy: EntropyRequest): Promise<GeneratedMnemonic> {
    return backend().generate(wordCount, language, entropy);
  },

  validate(mnemonic: string, customWordlist?: readonly string[]): Promise<MnemonicValidation> {
    return backend().validate(mnemonic, customWordlist ? [...customWordlist] : undefined);
  },

  async derive(request: CommonRequest): Promise<DerivedKey> {
    if (seedBackend() !== 'zeta') {
      return backend().derive(request);
    }
    return deriveThroughSeed(request, await bip39SeedHex(request.mnemonic, request.passphrase));
  },

  /** Every address of a `[…]` scan range — the list under the bracket field. */
  async deriveRange(request: RangeRequest): Promise<RangeAddresses> {
    if (seedBackend() !== 'zeta') {
      return backend().deriveRange(request);
    }
    return deriveRangeThroughSeed(request, await bip39SeedHex(request.mnemonic, request.passphrase));
  },

  /**
   * The BRC-42 payment key. On `zeta` the shared secret, the tweak and the payment key are computed by
   * Zeta as well (the invoice text comes from the Rust result, because the BRC-29 wording is policy),
   * and every field is compared before the key is shown. The object returned is the Rust one — it holds
   * the WIFs, which are an encoding, not a derivation.
   */
  async deriveEcdh(request: EcdhRequest): Promise<EcdhDerived> {
    const fromRust = await backend().deriveEcdh(request);
    if (seedBackend() !== 'zeta') return fromRust;

    const seed = await bip39SeedHex(request.mnemonic, request.passphrase);
    const record = await deriveEcdhRecord(
      seed,
      request.path,
      fromRust.counterpartyPublicKey,
      fromRust.invoice,
      request.network === 'testnet' ? 1 : 0,
    );
    const pairs: [string, string | undefined, string | undefined][] = [
      ['shared secret', record.shared, fromRust.sharedSecret],
      ['tweak', record.tweak, fromRust.tweak],
      ['identity public key', record.ipk, fromRust.identityPublicKey],
      ['identity address', record.iaddr, fromRust.identityAddress],
      ['payment public key', record.pubkey, fromRust.publicKey],
      ['payment address', record.address, fromRust.address],
      ['counterparty address', record.caddr, fromRust.counterpartyAddress],
    ];
    for (const [label, zeta, rust] of pairs) {
      if (String(zeta ?? '').toLowerCase() === String(rust ?? '').toLowerCase()) continue;
      throw new Error(
        `Zeta and Rust derive a different ${label} for this payment. Refusing to show a key from either side.`,
      );
    }
    return fromRust;
  },

  /**
   * A suffix scan — one payment address per suffix, for recovering a lost payment.
   *
   * On `zeta` every row is computed twice: the invoice **template** is composed here (the wording is
   * policy, exactly as for `deriveEcdh`) and `mz_ecdh_range` substitutes the index, derives the
   * payment key and the nonce slot. The rows are compared with Rust's — index, nonce address, public
   * key, address **and** the invoice, so a drift in the composer shows up as well as one in the
   * arithmetic. The object returned is the Rust one: it holds the WIFs, which are an encoding.
   */
  async deriveEcdhRange(request: EcdhRangeRequest): Promise<EcdhRangeAddresses> {
    const fromRust = await backend().deriveEcdhRange(request);
    if (seedBackend() !== 'zeta') return fromRust;

    const seed = await bip39SeedHex(request.mnemonic, request.passphrase);
    const template = invoiceTemplate(request, fromRust.suffixTemplate);
    const rows = await deriveEcdhRangeRecord(
      seed,
      request.path,
      fromRust.counterpartyPublicKey,
      template,
      fromRust.nonceBasePath,
      request.from,
      fromRust.limit,
      request.network === 'testnet' ? 1 : 0,
    );
    if (rows.length !== fromRust.entries.length) {
      throw new Error(
        `Zeta produced ${rows.length} scan row(s) where Rust produced ${fromRust.entries.length}. ` +
          'Refusing to show a recovery listing from either side.',
      );
    }
    for (const [position, row] of rows.entries()) {
      const rust = fromRust.entries[position];
      if (!rust) throw new Error(`Zeta produced a scan row ${position} that Rust does not have`);
      const suffix = rust.suffix;
      const nonce = suffixIsIndex(suffix, row.index) ? row.nonceAddress : '';
      const pairs: [string, string, string][] = [
        ['index', String(row.index), String(rust.index)],
        ['invoice', suffixInvoice(template, row.index), rust.invoice],
        ['nonce address', nonce, rust.nonceAddress],
        ['public key', row.publicKey, rust.publicKey],
        ['address', row.address, rust.address],
      ];
      for (const [label, zeta, expected] of pairs) {
        if (zeta.toLowerCase() === expected.toLowerCase()) continue;
        throw new Error(
          `Zeta and Rust derive a different ${label} in scan row ${position} (suffix ${suffix}). ` +
            'Refusing to show a recovery listing from either side.',
        );
      }
    }
    return fromRust;
  },

  buildBackup(request: CommonRequest & { format: ExportFormat }): Promise<BackupOutput> {
    return backend().buildBackup(request);
  },

  /** Reads a v1 backup file — the same parser in the shell and in the browser. */
  importBackup(json: string): Promise<ImportedBackup> {
    return backend().importBackup(json);
  },

  /** Opens the file picker; resolves `null` when the user cancelled. */
  openBackupFile(): Promise<string | null> {
    return backend().openBackupFile();
  },

  save(fileName: string, contents: string): Promise<string | null> {
    return backend().save(fileName, contents);
  },

  appInfo(): Promise<AppInfo> {
    return backend().appInfo();
  },

  estimateBits(method: EntropyMethod, payload: string): Promise<number> {
    return backend().estimateBits(method, payload);
  },

  /** What the screen-capture guard is doing right now — and whether this platform can switch it. */
  captureStatus(): Promise<CaptureStatus> {
    return backend().captureStatus();
  },

  /** Switches the guard **and stores the choice**; the answer is the state that is now in force. */
  setCaptureProtection(protectedState: boolean): Promise<CaptureStatus> {
    return backend().setCaptureProtection(protectedState);
  },

  /**
   * The language the Windows installer was run in, as an app locale id (`null` everywhere else).
   * Read once at startup, only while the user has not chosen a language in the app.
   */
  installedLanguage(): Promise<string | null> {
    return backend().installedLanguage();
  },

  /**
   * Opens one of the two brand targets in the **operating system's** handler: the website in the
   * default browser, `1o Studio` through its `bitcoin://` protocol.
   *
   * The caller passes a *name*, not a URL — the Rust side owns the mapping, so the web layer cannot
   * turn this command into a general "open any link". In a plain browser (dev server) there is no
   * shell, so the same two URLs fall back to `window.open`.
   */
  openBrandTarget(target: BrandTarget): Promise<void> {
    if (isShellAvailable()) {
      return invoke('open_brand_target', { target });
    }
    window.open(BRAND_TARGET_URLS[target], '_blank', 'noopener,noreferrer');
    return Promise.resolve();
  },
};

/** The two targets the brand flipper knows. `site` = 0o, `studio` = 1o, `moneybutton` = the extension. */
export type BrandTarget = 'site' | 'studio' | 'moneybutton';

/**
 * Der Wirt, unter dem 0o läuft — **je Kanal ein anderer** (0o selbst führt ihn in
 * `config/environment.<env>.json::homepage`: dev/test/production).
 *
 * Der Wert kommt aus dem Build (`VITE_SITE_ORIGIN`, gesetzt von `build-test.yml` für `test` und
 * `release.yml` für `stable`); ohne ihn gilt der Produktionswirt. Eine falsche Angabe wird
 * **verworfen**, nicht übernommen: der Link geht auf unsere Domain oder gar nicht — ein Tippfehler
 * in einer Workflow-Datei soll nicht auf einen fremden Wirt zeigen. `http://` ist nur für den
 * lokalen Entwicklungslauf erlaubt.
 */
const SITE_HOSTS = ['dev.0o-to-1o.pro', 'test.0o-to-1o.pro', '0o-to-1o.pro'] as const;
const SITE_ORIGIN_DEFAULT = 'https://0o-to-1o.pro';

export function siteOrigin(): string {
  const raw = String(import.meta.env.VITE_SITE_ORIGIN ?? '')
    .trim()
    .replace(/\/+$/, '');
  if (!raw) return SITE_ORIGIN_DEFAULT;
  try {
    const url = new URL(raw);
    const local = url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
    const ours = url.protocol === 'https:' && SITE_HOSTS.includes(url.hostname as (typeof SITE_HOSTS)[number]);
    if (!local && !ours) {
      throw new Error(`VITE_SITE_ORIGIN points at ${url.hostname}, which is not one of our hosts`);
    }
    return url.origin;
  } catch (error) {
    console.warn('[site] ignoring VITE_SITE_ORIGIN, falling back to production', error);
    return SITE_ORIGIN_DEFAULT;
  }
}

/** Browser fallback only — inside the shell `commands.rs` decides (`site`/`studio`/`moneybutton`). */
export const BRAND_TARGET_URLS: Record<BrandTarget, string> = {
  site: `${siteOrigin()}/`,
  studio: 'bitcoin://',
  // The Moneybutton is the browser extension; its download page resolves `moneybutton` to the
  // extension section (`download-sections.ts::SECTION_ALIASES`).
  moneybutton: `${siteOrigin()}/#/downloads/moneybutton`,
};
