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
  /** Address of the nonce key at `<nonceBasePath>/<index>` — the input side of the row. */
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
  /** Base path the nonce addresses came from (`m/0'/3'` unless the caller says otherwise). */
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
  /** Base path of the nonce keys; default `m/0'/3'` (the 0o nonce branch). */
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

// --- transport ------------------------------------------------------------------------------

interface Backend {
  generate(wordCount: number, language: MnemonicLanguage, entropy: EntropyRequest): Promise<GeneratedMnemonic>;
  validate(mnemonic: string, customWordlist?: readonly string[]): Promise<MnemonicValidation>;
  derive(request: CommonRequest): Promise<DerivedKey>;
  deriveRange(request: RangeRequest): Promise<RangeAddresses>;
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
  deriveRange: request => invoke('derive_range', { request }),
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
  deriveRange: request => wasmCall('derive_range', request),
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

export const api = {
  generate(wordCount: number, language: MnemonicLanguage, entropy: EntropyRequest): Promise<GeneratedMnemonic> {
    return backend().generate(wordCount, language, entropy);
  },

  validate(mnemonic: string, customWordlist?: readonly string[]): Promise<MnemonicValidation> {
    return backend().validate(mnemonic, customWordlist ? [...customWordlist] : undefined);
  },

  derive(request: CommonRequest): Promise<DerivedKey> {
    return backend().derive(request);
  },

  /** Every address of a `[…]` scan range — the list under the bracket field. */
  deriveRange(request: RangeRequest): Promise<RangeAddresses> {
    return backend().deriveRange(request);
  },

  deriveEcdh(request: EcdhRequest): Promise<EcdhDerived> {
    return backend().deriveEcdh(request);
  },

  /** A suffix scan — one payment address per suffix, for recovering a lost payment. */
  deriveEcdhRange(request: EcdhRangeRequest): Promise<EcdhRangeAddresses> {
    return backend().deriveEcdhRange(request);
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

/** The two targets the brand flipper knows. `site` = 0o, `studio` = 1o. */
export type BrandTarget = 'site' | 'studio';

/** Browser fallback only — inside the shell `commands.rs` decides (`site`/`studio` allowlist). */
export const BRAND_TARGET_URLS: Record<BrandTarget, string> = {
  site: 'https://0o-to-1o.pro/',
  studio: 'bitcoin://',
};
