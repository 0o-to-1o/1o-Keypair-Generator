import { I18N } from '@aurelia/i18n';
import { bindable, resolve } from 'aurelia';
import {
  api,
  isShellAvailable,
  siteOrigin,
  type AppInfo,
  type BackupOutput,
  type DerivedKey,
  type EcdhDerived,
  type EcdhRangeAddresses,
  type EntropyMethod,
  type EntropyMode,
  type ExportFormat,
  type MnemonicLanguage,
  type MnemonicValidation,
  type Network,
  type ImportedBackup,
  type RangeAddress,
} from '../../services/keypair-api.ts';
import { looksLikePaymail, resolvePaymail } from '../../services/paymail.ts';
import {
  inferLanguage,
  isCustomWord,
  isWord,
  MNEMONIC_LANGUAGES,
  normalizeWord,
  parseCustomWordlist,
  suggest,
  suggestCustomWord,
  type ImportedWordlist,
} from '../../services/wordlist.ts';
import type { PageModel } from '../page-model.ts';
import './generator.scss';

type MessageKind = 'ok' | 'warn' | 'error' | 'info';

/**
 * One mnemonic field. An **object** on purpose: `repeat.for` tracks identity, so editing
 * `word.value` updates the text without rebuilding the item — rebuilding would drop focus and
 * the input handlers mid-keystroke.
 */
export interface WordField {
  value: string;
}

/** One path shortcut. `note` sits on the right of the row; `bracketPath` is used in bracket mode. */
export interface PathPreset {
  label: string;
  path: string;
  note?: string;
  bracketPath?: string;
}

const SUPPORTED_WORD_COUNTS = [12, 15, 18, 21, 24];

/**
 * Where the suffix field starts: empty, so the invoice is the prefix alone. The counter form
 * (`7`, `[7]`) stays a shorthand the page resolves into that child's address — never a value it
 * fills in by itself, because a number in the field must be one the user typed.
 */
const EMPTY_SUFFIX = '';

const wordFields = (length: number, values: string[] = []): WordField[] =>
  Array.from({ length }, (_, index) => ({ value: values[index] ?? '' }));

/** `true` when the path carries a `[…]` scan range — only the bracket mode gives it a meaning. */
const hasBracket = (path: string): boolean => path.includes('[');

/** Is a **file** being dragged? Dragged text or a link must not raise the drop overlay. */
const isFileDrag = (dataTransfer: DataTransfer | null | undefined): boolean =>
  !!dataTransfer && Array.from(dataTransfer.types ?? []).includes('Files');

/**
 * Name or MIME type says JSON. Only the rough shape is checked here — whether the file *is* a
 * backup decides the core's parser (`backup::import`), not this line.
 */
const isJsonFile = (file: { name?: string; type?: string }): boolean => {
  const name = (file?.name ?? '').toLowerCase();
  const type = (file?.type ?? '').toLowerCase();
  return name.endsWith('.json') || type.includes('json') || type === '';
};

/** The part before a `[…]` scan range — the most a plain path can express. */
const withoutBracket = (path: string): string => {
  const at = path.indexOf('[');
  const base = (at === -1 ? path : path.slice(0, at)).trim().replace(/\/+$/, '');
  return !base || base.toLowerCase() === 'm' ? 'm/' : base;
};

/**
 * Die Segmente eines Pfads, ohne Namensraum: `pki/1'/1'/` und `m/1'/1'` ergeben beide `1'/1'`.
 *
 * Der Node-Pfad (Karte 2) und der Identitätsteil aus dem Profilfeld stehen in verschiedenen
 * Schreibweisen auf demselben Schirm; verkettet wird **nach** diesem Schritt, damit „Node Path",
 * „Identity Path" und „Total Path" dieselbe Sprache sprechen (`ecdhPathTotal`, `identityPath`).
 */
function pathSegments(raw: string): string {
  return String(raw ?? '')
    .trim()
    .replace(/^pki\//i, '')
    .replace(/^m\//i, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '');
}

/**
 * The generator page: mnemonic, derivation, ECDH payment key, JSON backup — plus the explanations
 * that sit under each step. No router, no store: theme and language are the only state that
 * survives a restart (see `ThemeService` and `src/i18n/locales.ts`).
 *
 * `revealed` is owned by the shell (`src/app.ts`) because the title bar lives there; the page only
 * shows the brand flipper and forwards the toggle back up.
 */
export class Generator {
  private readonly i18n: I18N = resolve(I18N);

  @bindable public revealed = true;
  @bindable public onToggleReveal: () => void = () => {
    /* the shell replaces this */
  };
  /** Set by the shell: `true` inside the Tauri window (desktop or Android). */
  @bindable public isTauri = false;

  public activate(model: PageModel): void {
    this.revealed = model.revealed;
    // `activate` runs before the bindable is bound, so the initial folds have to be set here — the
    // change callback would not fire for a value that is already in place at bind time.
    this.pathOpen = model.revealed;
    this.addressPathOpen = model.revealed;
    this.onToggleReveal = model.onToggleReveal;
    this.isTauri = model.isTauri;
  }

  /**
   * The desktop window draws the brand flipper in its own title bar (`src/components/title-bar`),
   * so the page header would repeat the name and the tagline right below it. Android keeps the
   * system chrome and a plain browser has no window API at all — both still need the header.
   */
  public get showHeader(): boolean {
    return !this.isTauri || this.isAndroid;
  }

  /** Masking while a suggestion list is open would leave it on screen — and its Enter key live. */
  public revealedChanged(): void {
    // A new mask state starts uniform: every row back to the eye, overrides forgotten.
    this.rowHidden = {};
    // Both path fields are paths, not keys: masking puts the blocks away instead of dotting them,
    // and revealing brings them back. One click on a header overrides either way.
    this.pathOpen = this.revealed;
    this.addressPathOpen = this.revealed;
    if (!this.revealed) {
      this.closeSuggestions();
    }
  }

  public readonly shellAvailable = isShellAvailable();

  /**
   * Der Moneybutton-Download der **eigenen** Ausgabe: `test` zeigt auf `test.0o-to-1o.pro`, `stable`
   * auf `0o-to-1o.pro` (`siteOrigin()` liest `VITE_SITE_ORIGIN`, gesetzt vom Build).
   */
  public readonly moneybuttonUrl = `${siteOrigin()}/#/downloads/moneybutton`;

  /**
   * Der Hinweis hinter der ECDH-Überschrift führt zur Moneybutton-Seite. Im Browser reicht das
   * `href`; im Fenster gibt es keine Adresszeile und keinen zweiten Tab, deshalb öffnet dort der
   * OS-Handler — über einen **Namen** (`api.openBrandTarget`), nicht über diese URL: die Allowlist
   * steht in `commands.rs`, damit die Seite kein beliebiges Ziel öffnen kann.
   */
  public openMoneybutton(event: Event): void {
    if (!isShellAvailable()) return;
    event.preventDefault();
    void api
      .openBrandTarget('moneybutton')
      .catch(error => console.warn('[generator] could not open the Moneybutton page', error));
  }
  /** On Android there is no reliable "save as" dialog — copying the JSON is the safe path. */
  public readonly isAndroid = typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);
  public readonly wordCounts = SUPPORTED_WORD_COUNTS;
  public readonly mnemonicLanguages = MNEMONIC_LANGUAGES;
  /** `labelKey` instead of a label: the template translates it and follows a language switch. */
  public readonly entropyMethods: { id: EntropyMethod; labelKey: string }[] = [
    { id: 'system', labelKey: 'entropy.system' },
    { id: 'dice', labelKey: 'entropy.dice' },
    { id: 'coin', labelKey: 'entropy.coin' },
    { id: 'hex', labelKey: 'entropy.hex' },
    { id: 'mouse', labelKey: 'entropy.pointer' },
  ];
  /**
   * Paths people actually use. The two `Twetch` chips follow the official wallet derivation
   * (https://wallet-docs.twetch.app/wallet-derivation.html), which defines **two** keys —
   * they are not two spellings of one path:
   *
   *  - **Account key `m/0/0`** (`Twetch`): the identity key. It signs in, signs Twetch data and
   *    does the ECIES chat key exchange, and its address is the one you deposit to (address/QR).
   *    A 0o card scans exactly this path (`m/[0:0;1:0]` **below the master key**), so a card that
   *    should show the deposit balance must be made from the **master** xpub with this range.
   *  - **Wallet key `m/44'/0'/0'/0`** (`Twetch wallet`): the rotating branch that hands out a new
   *    key per transaction/receive address (`m/44'/0'/0'/0/<index>`).
   *
   * Using the wallet branch for the deposit address (or the account key as an `m/44'` child) is
   * how a funded Twetch account ends up with "no balance" in a wallet that scans the other one.
   */
  public readonly pathPresets: PathPreset[] = [
    // Twetch ACCOUNT key: m/0/0 — master key + type 0 / index 0.
    { label: 'm/', path: 'm/', note: 'Twetch', bracketPath: 'm/[0:0]' },
    { label: "m/0'", path: "m/0'" },
    // Twetch WALLET key: m/44'/0'/0'/0 — the rotating per-transaction branch.
    { label: "m/44'/0'/0'", path: "m/44'/0'/0'", note: 'Twetch wallet', bracketPath: "m/44'/0'/0'/[0:0]" },
    { label: "m/1'/1'", path: "m/1'/1'" },
    // A scan range in the 0o spelling: `0:0-5` = type 0, indices 0…5; `1:5` = type 1, index 5.
    { label: 'path/[0:0-5;1:5]', path: 'path/0/0', bracketPath: 'path/[0:0-5;1:5]' },
  ];

  public wordCount = 12;
  public generationLanguage: MnemonicLanguage = 'english';
  public words: WordField[] = wordFields(12);
  public passphrase = '';
  public usePassphrase = false;
  /**
   * `true`: **one** path field whose `[…]` scan range is interpreted
   * (`m/44'/0'/0'/[0:0;1:0]`) — the key comes from the part before the bracket, the address from
   * the first index of every type. `false`: the two fields as before, brackets get no meaning.
   */
  public bracketMode = false;
  /**
   * The path field of the mode that is switched off. Toggling swaps the two, so neither side
   * loses what was typed — a bracket only exists in bracket mode, so returning from it brings
   * back the base part.
   */
  private plainPath = '';
  private bracketPath = '';

  public path = 'm/';
  /** The path list hangs off the field's focus — no button permanently sitting next to it. */
  public pathListOpen = false;
  /**
   * The path field is folded to its caption while the secrets are masked — same trade as the
   * address path below: a path is not a key, so it is put away rather than dotted.
   */
  public pathOpen = true;
  /**
   * The path the **address and public key** come from, in the 0o child-card spelling:
   * `path/0/0/` means "0/0 below the path above" (`m/44'/0'/0'` → `m/44'/0'/0'/0/0`).
   * An absolute `m/…` is taken as it is.
   */
  public addressPath = 'path/0/0/';
  /**
   * Presets for the address path — **only the path, no description**: `path/…` is the funds vault
   * (non-hardened receive/change), `pki/…` are the BRC-157 identity profiles (`pki/<branch>'/<i>'/`,
   * branch 0 = user, 1 = server). They appear in the same focus list the path field above uses.
   */
  public readonly addressPathPresets = [
    'path/0/0',
    'path/1/0',
    'path/[0:0-5;1:5]',
    "pki/0'/0'/",
    "pki/0'/1'/",
    "pki/0'/2'/",
    "pki/0'/3'/",
    "pki/1'/0'/",
    "pki/1'/1'/",
    "pki/1'/2'/",
    "pki/1'/3'/",
  ];
  public addressPathListOpen = false;
  /**
   * The address path block is folded to its header while the secrets are masked — a path is not a
   * key, so it is put away rather than dotted. Clicking the header unfolds it, masked or not.
   */
  public addressPathOpen = true;
  public network: Network = 'mainnet';
  public format: ExportFormat = 'HD';

  public entropyMethod: EntropyMethod = 'system';
  public entropyMode: EntropyMode = 'mix';
  public diceInput = '';
  public coinInput = '';
  public hexInput = '';
  public mouseInput = '';
  public estimateBits = 0;
  public capturingPointer = false;
  /** The entropy dialog — `showModal()` brings the focus trap and the top layer along. */
  public entropyDialog: HTMLDialogElement | null = null;
  private pointerSamples: string[] = [];

  public derived: DerivedKey | null = null;
  /** Address + public key from `addressPath` — a second derivation of the same seed. */
  public addressKey: DerivedKey | null = null;
  public addressPathError = '';
  /**
   * Every address of a `[…]` scan range. The core caps the rows (`rangeLimit` grows on demand),
   * because a range like `[0:0-9999]` is legitimate and must not build ten thousand keys.
   */
  public rangeAddresses: RangeAddress[] = [];
  public rangeBase = '';
  public rangeTotal = 0;
  public rangeError = '';
  public rangeLimit = 20;
  public validation: MnemonicValidation | null = null;
  public importedWordlist: ImportedWordlist | null = null;
  public customWordlistFileName = '';
  public customWordlistFileInput: HTMLInputElement | null = null;
  public customWordlistError = '';
  public source = '';
  public entropyHex = '';
  public backup: BackupOutput | null = null;
  public backupSavedTo = '';

  // Import of a `0o.card-backup` v1 file. The text is parsed by the core (`backup::import`), so
  // the browser build and the desktop build accept exactly the same files.
  public importText = '';
  public imported: ImportedBackup | null = null;
  public importError = '';
  public importBusy = false;
  /** The import pane (paste field + file dialog) is unfolded. */
  public importOpen = false;
  /**
   * A file hovers over the window. `#/welcome` (0o) and `#/native/home` (1o Studio) take a
   * `0o.card-backup` that way; this app takes the same gesture — the whole window is the target,
   * and the overlay only exists while a **file** is dragged.
   */
  public dragActive = false;
  /**
   * The JSON code block is unfolded. The bar above it shows filename and size either way, so a
   * collapsed card still says what `Export` would write.
   */
  public jsonOpen = true;
  /**
   * The exact JSON `Export` would write. Built from the same builder, so what is shown can never
   * drift from what is downloaded.
   */
  public preview: BackupOutput | null = null;
  public previewBusy = false;
  public previewError = '';

  // BRC-42 payment key (ECDH). `prefix` plays the role the derivation path plays for BIP-32,
  // `suffix` plays the role the passphrase plays: both only feed the invoice string.
  //
  // The card is opt-in, and the switch is the **profile path**: the identity key comes from
  // `pki/<branch>'/<profile>'/` (BRC-157), not from the path of card 2 — that is how the 0o
  // wallet derives it. Committing the field opens the card; an empty field closes it again.
  public readonly securityLevels = ['0', '1', '2'];
  /**
   * The paths behind the profile field — paths only, no labels, in the legacy 0o spelling
   * (`pki/<branch>'/<profile>'/`): branch 0 is the user, branch 1 the service.
   */
  public readonly ecdhProfilePathPresets = [
    "pki/0'/0'/",
    "pki/0'/1'/",
    "pki/0'/2'/",
    "pki/0'/3'/",
    "pki/1'/0'/",
    "pki/1'/1'/",
    "pki/1'/2'/",
    "pki/1'/3'/",
  ];
  /** The field text. `pki/` is the namespace root — a starting point, not a chosen profile. */
  public ecdhProfilePath = 'pki/';
  /** The committed path; empty while the card is closed. */
  public ecdhProfilePathApplied = '';

  /** Der Node-Pfad aus Karte 2, in derselben Schreibweise wie der Total Path. */
  public get ecdhPathNode(): string {
    const node = pathSegments(this.path);
    return node ? `m/${node}/` : 'm/';
  }

  /** Der Identitätsteil aus dem Profilfeld — **in seiner eigenen Schreibweise** (`pki/1'/1'/`). */
  public get ecdhPathIdentity(): string {
    const raw = String(this.ecdhProfilePathApplied ?? '').trim();
    if (!raw) {
      return '/';
    }
    return raw.endsWith('/') ? raw : `${raw}/`;
  }

  /** Auf/Zu für die Pfad-Zeilen — zugeklappt kostet die Auskunft eine Zeile statt drei. */
  public ecdhPathsOpen = false;

  public toggleEcdhPaths(): void {
    this.ecdhPathsOpen = !this.ecdhPathsOpen;
  }

  /**
   * **Wo die Karte wirklich rechnet: Node-Pfad, dann die Identität darunter** (Vorgabe 2026-12-11:
   * „Node Path m/0'/1'/ · Identity Path /1'/1'/ · Total Path m/0'/1'/1'/1'/").
   *
   * Dieselbe Verkettung benutzt `identityPath()` — sonst zeigte die Zeile etwas anderes als das,
   * woran abgeleitet wird.
   */
  public get ecdhPathTotal(): string {
    const segments = [pathSegments(this.path), pathSegments(this.ecdhProfilePathApplied)].filter(Boolean).join('/');
    return segments ? `m/${segments}/` : 'm/';
  }
  public ecdhProfileListOpen = false;
  public ecdhCounterparty = '';
  /** The paymail whose public key is fetched into the counterparty field. */
  public ecdhPaymail = '';
  /** Display name from `public-profile` — empty until one has been fetched. */
  public ecdhPaymailName = '';
  public ecdhLookupBusy = false;
  public ecdhSecurityLevel = '2';
  public ecdhProtocol = '3241645161d8';
  /**
   * Which invoice string gets hashed. `raw` is **ours** — the plain `prefix/suffix` the 0o wallet
   * and paymail service hash — and it is the default. `brc29` is the canonical
   * `2-<level>-<protocol>-<prefix> <suffix>`, a secondary option for interop.
   */
  public ecdhInvoiceFormat: 'brc29' | 'raw' = 'raw';
  /**
   * **Wessen Schlüssel steht im Counterparty-Feld?** Beide Wege sind BRC-42 und rechnen dasselbe —
   * nur der beigesteuerte Schlüssel ist ein anderer:
   *
   *  - `nonce` (**Variante B**, die Vorgabe in 0o): der `noncePub` einer Zahlung, also das BIP32-Kind
   *    `<card-xpub>/[i_unused]`, das der Invoice-Suffix benennt. Er kommt ausschließlich aus der
   *    Remittance — **nicht** aus `pki`.
   *  - `identity` (**Variante A**): die Identität des Zahlers (`pki`-Kennung), pro Karte stabil und
   *    damit per Handle auflösbar.
   *
   * Die Wahl ändert **keine** Ableitung (`deriveEcdh` bleibt wie es ist) — nur Beschriftung, Hinweis
   * und ob der PKI-Lookup sinnvoll ist.
   */
  public ecdhPayerKeyMode: 'nonce' | 'identity' = 'nonce';
  public ecdhPrefix = '';
  /**
   * Empty until a suffix is typed, so the invoice is the prefix alone. An index-shaped suffix
   * (`7`, `[7]`) is resolved into the child's address and the derived values show the real,
   * hashed string — there is no spot that rewrites the field behind the scenes.
   */
  public ecdhSuffix = EMPTY_SUFFIX;
  /**
   * The Base58 address an index-shaped suffix stands for — the child at `<profile>/<index>`. That
   * address is what the invoice carries (`prefix/<BIP32-Adresse>`); the brackets never are.
   */
  public ecdhSuffixResolved = '';
  public ecdh: EcdhDerived | null = null;

  /**
   * The building blocks of the invoice, in the order they are chained together:
   * `prefix/suffix/random`. Prefix (public) and suffix (deterministically private) are **fixed** —
   * without them there is no invoice. The random value is closed as long as nobody switches it on;
   * „off" therefore produces exactly the string of the previous version (no extra byte).
   *
   * The axis: recomputable from the seed on the left, private on the right. The random value is
   * unique, but lost without it.
   *
   * A fourth string known only to us is deliberately **not** part of it: both sides must hash
   * the same text, otherwise there are two addresses — and whoever withholds the text takes the
   * spending key away from the recipient. That would be custody, not a building block of the invoice.
   */
  public ecdhRandomEnabled = false;
  public ecdhRandom = '';

  /** The list of derived values sits behind a disclosure and starts collapsed. */
  public ecdhOutputsOpen = false;
  public ecdhError = '';
  /**
   * Suffix scan (recovery). Off by default: it walks up to 2 000 rows, and a plain "what is my
   * payment address" derivation has no use for a list.
   */
  public ecdhScanEnabled = false;
  public ecdhScanFrom = '0';
  public ecdhScanCount = '10';
  public ecdhScan: EcdhRangeAddresses | null = null;
  public ecdhScanError = '';
  private ecdhTimer: ReturnType<typeof setTimeout> | null = null;
  /** A newer refresh wins: an older one may still be in flight and must not mix its rows in. */
  private ecdhRun = 0;
  private ecdhScanRun = 0;

  public busy = false;
  public message = '';
  public messageKind: MessageKind = 'info';
  public appInfo: AppInfo | null = null;
  /**
   * `true` once the crypto backend answered — `invoke` in the shell, the WebAssembly module in a
   * browser. Everything that computes a key is disabled until then, because an action that cannot
   * be computed must not look available.
   */
  public backendReady = false;
  private backendError = '';

  public suggestions: string[] = [];
  public suggestionIndex = 0;
  public activeWord = -1;
  /** Ctrl/⌘+A in a word field marks every word, so Ctrl/⌘+C copies the whole phrase. */
  public allWordsSelected = false;

  private deriveTimer: ReturnType<typeof setTimeout> | null = null;
  private estimateTimer: ReturnType<typeof setTimeout> | null = null;
  /**
   * The grace period after a blur, so the click on a suggestion still lands. It has to be
   * cancellable: typing into the next field within those 120 ms would otherwise have its fresh
   * list wiped by the *previous* field's timer.
   */
  private blurTimer: ReturnType<typeof setTimeout> | null = null;

  // ── lifecycle ──────────────────────────────────────────────────────────────

  public attached(): void {
    window.addEventListener('kg:link-failed', this.onLinkFailed);
    // The title bar (desktop) has no access to this component: it sends the choice as a
    // window event, and the generator reports its state back the same way.
    window.addEventListener('kg:network-changed', this.onNetworkChanged);
    // The whole window takes a dragged backup file — a page-level drop has no element to bind to
    // (the template is several roots), and the gesture is 0o's and 1o Studio's, not a field's.
    document.addEventListener('dragover', this.onFileDragOver);
    document.addEventListener('dragleave', this.onFileDragLeave);
    document.addEventListener('drop', this.onFileDrop);
    this.publishNetwork();
    void this.initBackend();
  }

  /** The generator owns the network; the shell only mirrors the value. */
  private publishNetwork(): void {
    window.dispatchEvent(new CustomEvent('kg:network-state', { detail: this.network }));
  }

  public onNetworkChanged = (event: Event): void => {
    const detail = (event as CustomEvent<Network>).detail;
    if (detail === 'mainnet' || detail === 'testnet') {
      void this.setNetwork(detail);
    }
  };

  /**
   * Asks the backend for its version — which is also how it gets loaded. In the shell that is one
   * `invoke`; in a browser it fetches and initialises the WebAssembly module, so the first call is
   * what turns `backendReady` on.
   */
  private async initBackend(): Promise<void> {
    try {
      this.appInfo = await api.appInfo();
      this.backendError = '';
      this.backendReady = true;
      // No startup toast about the backend: which one is baked in is visible in the file name.
    } catch (error) {
      this.backendError = error instanceof Error ? error.message : String(error);
      this.notify('error', this.backendError);
    }
  }

  public detaching(): void {
    window.removeEventListener('kg:link-failed', this.onLinkFailed);
    window.removeEventListener('kg:network-changed', this.onNetworkChanged);
    document.removeEventListener('dragover', this.onFileDragOver);
    document.removeEventListener('dragleave', this.onFileDragLeave);
    document.removeEventListener('drop', this.onFileDrop);
    if (this.deriveTimer) {
      clearTimeout(this.deriveTimer);
    }
    if (this.estimateTimer) {
      clearTimeout(this.estimateTimer);
    }
    if (this.ecdhTimer) {
      clearTimeout(this.ecdhTimer);
    }
    if (this.blurTimer) {
      clearTimeout(this.blurTimer);
    }
  }

  // ── derived view state ─────────────────────────────────────────────────────

  public get mnemonic(): string {
    return this.words
      .map(word => word.value.trim().toLowerCase())
      .filter(Boolean)
      .join(' ');
  }

  public get filledWords(): number {
    return this.words.filter(word => word.value.trim().length > 0).length;
  }

  public get isComplete(): boolean {
    return this.filledWords === this.wordCount && this.validation?.valid === true;
  }

  public get canExport(): boolean {
    return this.isComplete && this.derived !== null;
  }

  /** A committed profile path is what opens the ECDH card — there is no separate switch. */
  public get paymentKeyEnabled(): boolean {
    return this.ecdhProfilePathApplied !== '';
  }

  public get mask(): string {
    return '•'.repeat(48);
  }

  /**
   * Per-row choice, keyed by the row's copy key: `true` = hidden, `false` = shown, absent = follow
   * the eye. The template reads it as `rowHidden['id'] ?? !revealed`, which keeps both the record
   * and the eye inside the expression — Aurelia only re-renders what the expression itself reads,
   * so a helper method here would silently stop updating.
   */
  public rowHidden: Record<string, boolean> = {};

  /** Hide or unhide exactly this row, and nothing else. */
  public toggleRow(id: string): void {
    this.rowHidden = { ...this.rowHidden, [id]: !(this.rowHidden[id] ?? !this.revealed) };
  }

  /**
   * The absolute path the address rows were actually derived from — shown under the field, because
   * `path/0/0/` alone does not say where it lands. The core resolved it
   * (`derive::resolve_path`, `derive::bracket_child_path`), so the line cannot drift from the keys
   * and no path rule is duplicated in the web layer. Both modes answer the same way: a bracket
   * without a range and a bracket outside bracket mode both fall back to the address path.
   */
  public get resolvedAddressPath(): string {
    const path = this.addressKey?.path ?? '';
    if (!path) {
      return '—';
    }
    // The core returns paths with a trailing slash (`m/44'/0'/0'/0/0/`); the root keeps its `m/`.
    return path.length > 2 ? path.replace(/\/+$/, '') : path;
  }

  /**
   * `[73c5da0a/0/0]` — BIP-32 **key origin** of the address row: the master key's fingerprint plus
   * the path that key actually sits on. That is the string a wallet uses to say *which* key of
   * *which* seed it means (BIP-380), so cards from different seeds can be told apart. It is built
   * from the core's own values, never from a path rule re-implemented in the web layer.
   */
  public get addressOrigin(): string {
    const fingerprint = this.derived?.masterFingerprint ?? '';
    const path = this.addressKey?.path ?? '';
    if (!fingerprint || !path) {
      return '';
    }
    const suffix = path.replace(/^m/, '').replace(/\/+$/, '');
    return `[${fingerprint}${suffix}]`;
  }

  /**
   * `true` when the bracket mode actually carries a scan range. Without one it derives the
   * address from the address path, so toggling the mode never changes the keys.
   */
  public get hasBracketInPath(): boolean {
    return hasBracket(this.path);
  }

  /** More scan points exist than the list currently shows. */
  public get rangeTruncated(): boolean {
    return this.rangeTotal > this.rangeAddresses.length;
  }

  /**
   * The range error to show — suppressed when it is the one already printed next to the address
   * field. A broken bracket fails both derivations, and the same sentence twice reads like two
   * different problems.
   */
  public get rangeErrorVisible(): string {
    return this.rangeError && this.rangeError !== this.addressPathError ? this.rangeError : '';
  }

  public get entropyPayload(): string {
    switch (this.entropyMethod) {
      case 'dice':
        return this.diceInput;
      case 'coin':
        return this.coinInput;
      case 'hex':
        return this.hexInput;
      case 'mouse':
        return this.mouseInput;
      default:
        return '';
    }
  }

  public get showEntropyField(): boolean {
    return this.entropyMethod !== 'system';
  }

  public get entropyMethodLabelKey(): string {
    return this.entropyMethods.find(method => method.id === this.entropyMethod)?.labelKey ?? 'entropy.system';
  }

  public get entropyModeLabelKey(): string {
    return this.entropyMode === 'replace' ? 'entropy.replace' : 'entropy.mix';
  }

  /** Translated name of the active entropy source — used in the confirmation message. */
  public get entropyMethodLabel(): string {
    return this.i18n.tr(this.entropyMethodLabelKey);
  }

  /** Class-list helper: templates stay readable and no `is-active` string is duplicated. */
  public cls(base: string, active: boolean): string {
    return active ? `${base} is-active` : base;
  }

  // ── actions ────────────────────────────────────────────────────────────────

  public async generate(): Promise<void> {
    if (this.importedWordlist) {
      this.notify('warn', this.i18n.tr('mnemonic.customListRemoveBeforeGenerate'));
      return;
    }
    if (!this.guardBackend()) {
      return;
    }
    this.busy = true;
    this.backup = null;
    this.allWordsSelected = false;
    try {
      const generated = await api.generate(this.wordCount, this.generationLanguage, {
        method: this.entropyMethod,
        mode: this.entropyMode,
        payload: this.entropyPayload,
      });
      this.words = wordFields(generated.wordCount, generated.words);
      this.generationLanguage = generated.language;
      this.validation = null;
      this.source = generated.source;
      this.entropyHex = generated.entropyHex;
      this.closeSuggestions();
      this.notify('ok', this.i18n.tr('msg.generated', { n: this.entropyMethodLabel }));
      await this.refreshDerivation();
    } catch (error) {
      this.notify('error', String(error));
    } finally {
      this.busy = false;
    }
  }

  public setWordCount(count: number): void {
    if (count === this.wordCount) {
      return;
    }
    this.words = wordFields(
      count,
      this.words.map(word => word.value),
    );
    this.wordCount = count;
    this.validation = null;
    this.allWordsSelected = false;
    this.closeSuggestions();
    this.scheduleDerive();
  }

  public onGenerationLanguageChange(event: Event): void {
    const select = event.currentTarget;
    if (!(select instanceof HTMLSelectElement)) {
      throw new Error('Generation language change did not come from a select element.');
    }

    if (select.value === 'add-custom-wordlist') {
      select.value = this.generationLanguage;
      this.openCustomWordlist();
      return;
    }

    const language = this.mnemonicLanguages.find(option => option.id === select.value);
    if (!language) {
      throw new Error(`Unknown generation language: ${select.value}`);
    }
    this.generationLanguage = language.id;
    this.closeSuggestions();
  }

  public openCustomWordlist(): void {
    this.customWordlistFileInput?.click();
  }

  public async loadCustomWordlist(event: Event): Promise<void> {
    const input = event.currentTarget;
    if (!(input instanceof HTMLInputElement)) {
      return;
    }
    const file = input.files?.[0];
    input.value = '';
    if (!file) {
      return;
    }

    try {
      if (file.size > 1_000_000) {
        throw new Error('The custom wordlist file is too large.');
      }
      const imported = parseCustomWordlist(await file.text());
      this.importedWordlist = imported;
      this.customWordlistFileName = file.name;
      this.customWordlistError = '';
      this.validation = null;
      this.closeSuggestions();
      await this.refreshDerivation();
    } catch (error) {
      this.customWordlistError = String(error);
    }
  }

  public clearCustomWordlist(): void {
    this.importedWordlist = null;
    this.customWordlistFileName = '';
    this.customWordlistError = '';
    this.validation = null;
    this.closeSuggestions();
    this.scheduleDerive();
  }

  public async setNetwork(network: Network): Promise<void> {
    if (network === this.network) {
      return;
    }
    this.network = network;
    this.publishNetwork();
    this.backup = null;
    await this.refreshDerivation();
  }

  /**
   * For the flipper: a bound reference, not a bare method name — otherwise Aurelia hands
   * `setNetwork` over without `this`, and the call lands nowhere.
   */
  public readonly chooseNetwork = (network: Network): void => {
    void this.setNetwork(network);
  };

  public setFormat(format: ExportFormat): void {
    this.format = format;
    this.backup = null;
  }

  public setEntropyMethod(method: EntropyMethod): void {
    this.entropyMethod = method;
    this.scheduleEstimate();
  }

  public setEntropyMode(mode: EntropyMode): void {
    this.entropyMode = mode;
    this.scheduleEstimate();
  }

  public onEntropyInput(): void {
    this.scheduleEstimate();
  }

  public openEntropy(): void {
    this.entropyDialog?.showModal();
  }

  public closeEntropy(): void {
    this.entropyDialog?.close();
  }

  /** Only a click that lands on the dialog box itself (the backdrop) closes it, not one inside. */
  public onEntropyBackdrop(event: MouseEvent): void {
    if (event.target === this.entropyDialog) {
      this.closeEntropy();
    }
  }

  /**
   * Escape closes the modal. Native `<dialog>` does that itself, but only where the browser has
   * the close-request machinery (and not when a page-level handler eats the key) — this keeps it
   * working everywhere and is the one place the rule lives.
   */
  public onEntropyKeydown(event: KeyboardEvent): void {
    if (event.key !== 'Escape') {
      return;
    }
    event.preventDefault();
    this.closeEntropy();
  }

  /** Escape and the close button both end here. Collected pointer samples stay. */
  public onEntropyClosed(): void {
    this.capturingPointer = false;
  }

  public clearPointerSamples(): void {
    this.pointerSamples = [];
    this.mouseInput = '';
    this.capturingPointer = true;
    this.scheduleEstimate();
  }

  public onPointerMove(event: PointerEvent): void {
    if (!this.capturingPointer || this.entropyMethod !== 'mouse') {
      return;
    }
    const target = event.currentTarget as HTMLElement;
    const rect = target.getBoundingClientRect();
    const x = Math.round(event.clientX - rect.left);
    const y = Math.round(event.clientY - rect.top);
    const t = Math.round(performance.now());
    this.pointerSamples.push(`${x},${y},${t}`);
    // 400 samples is far past 128 bit (2 bit each, conservatively) and keeps the IPC small.
    if (this.pointerSamples.length > 400) {
      this.pointerSamples.shift();
    }
    this.mouseInput = this.pointerSamples.join(';');
    this.scheduleEstimate();
  }

  // ── mnemonic inputs ────────────────────────────────────────────────────────

  public onWordInput(index: number, event: Event): void {
    const input = event.target as HTMLInputElement;
    const clean = normalizeWord(input.value).replace(/[^\p{L}\p{M}]/gu, '');
    if (clean !== input.value) {
      input.value = clean;
    }
    // Same object, new value: the repeat keeps the element (and its focus).
    this.words[index].value = clean;
    this.validation = null;
    this.allWordsSelected = false;
    this.updateSuggestions(index);
    this.scheduleDerive();
  }

  public onWordFocus(index: number): void {
    this.cancelPendingBlur();
    this.allWordsSelected = false;
    this.updateSuggestions(index);
  }

  public onWordBlur(): void {
    // The click on a suggestion fires before blur on some platforms; a short delay keeps it.
    this.blurTimer = setTimeout(() => {
      this.blurTimer = null;
      this.closeSuggestions();
    }, 120);
  }

  public onWordKeydown(index: number, event: KeyboardEvent): void {
    if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'a') {
      if (this.mnemonic) {
        event.preventDefault();
        this.selectAllWords();
      }
      return;
    }

    if (this.allWordsSelected) {
      const modifierOnly =
        event.key === 'Control' || event.key === 'Meta' || event.key === 'Shift' || event.key === 'Alt';
      const copyShortcut = (event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'c';
      if (!modifierOnly && !copyShortcut) {
        this.allWordsSelected = false;
      }
    }

    if (this.activeWord === index && this.suggestions.length > 0) {
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        this.suggestionIndex = (this.suggestionIndex + 1) % this.suggestions.length;
        this.revealActiveSuggestion();
        return;
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault();
        this.suggestionIndex = (this.suggestionIndex - 1 + this.suggestions.length) % this.suggestions.length;
        this.revealActiveSuggestion();
        return;
      }
      if (event.key === 'PageDown' || event.key === 'PageUp') {
        // A list of 136 words is longer than the panel — jump a page, not one row.
        event.preventDefault();
        const step = 8;
        const count = this.suggestions.length;
        const delta = event.key === 'PageDown' ? step : -step;
        this.suggestionIndex = (this.suggestionIndex + delta + count) % count;
        this.revealActiveSuggestion();
        return;
      }
      if (event.key === 'Enter' || event.key === 'Tab') {
        event.preventDefault();
        this.acceptSuggestion();
        return;
      }
      if (event.key === 'Escape') {
        event.preventDefault();
        this.closeSuggestions();
        return;
      }
    }

    if (event.key === ' ' || event.key === 'Enter') {
      event.preventDefault();
      if (index + 1 < this.wordCount) {
        this.focusWord(index + 1);
      }
      return;
    }

    if (event.key === 'Backspace' && !(this.words[index]?.value ?? '') && index > 0) {
      event.preventDefault();
      this.focusWord(index - 1);
    }
  }

  public acceptSuggestion(): void {
    if (this.activeWord < 0 || this.suggestions.length === 0) {
      return;
    }
    this.chooseSuggestion(this.suggestions[this.suggestionIndex]);
  }

  /** Picked from the dropdown (or accepted with Enter/Tab). */
  public chooseSuggestion(word: string): void {
    const index = this.activeWord;
    if (index < 0) {
      return;
    }
    this.words[index].value = word;
    this.closeSuggestions();
    if (index + 1 < this.wordCount) {
      this.focusWord(index + 1);
    }
    this.scheduleDerive();
  }

  public async onPaste(event: ClipboardEvent): Promise<void> {
    const text = event.clipboardData?.getData('text') ?? '';
    const parts = text.normalize('NFKD').trim().toLowerCase().split(/\s+/u).filter(Boolean);
    if (parts.length < 2) {
      // A single word: let the browser paste it into the focused field.
      return;
    }
    event.preventDefault();
    this.applyPhrase(parts);
    await this.refreshDerivation();
  }

  private selectAllWords(): void {
    this.allWordsSelected = true;
    this.closeSuggestions();
    const focused = document.activeElement;
    if (focused instanceof HTMLInputElement && focused.id.startsWith('kg-word-')) {
      focused.select();
    }
  }

  public onWordsPointerDown(): void {
    this.allWordsSelected = false;
  }

  /** Ctrl/⌘+C while every word is marked writes the complete phrase in one go. */
  public onWordsCopy(event: ClipboardEvent): void {
    if (!this.allWordsSelected || !this.mnemonic) {
      return;
    }
    event.preventDefault();
    event.clipboardData?.setData('text/plain', this.mnemonic);
    this.allWordsSelected = false;
    this.scheduleClipboardClear(this.mnemonic);
    this.notify('ok', this.i18n.tr('msg.phraseCopied'));
  }

  /**
   * Which copy button currently shows „copied". The key is the value itself: every button
   * copies its own text, so only the one pressed lights up green. After two seconds it is
   * the normal button again.
   */
  copiedKey = '';
  private copiedTimer: ReturnType<typeof setTimeout> | null = null;

  /**
   * The confirmation is the **button itself**: green with a check mark for two seconds, no toast.
   * `labelKey` stays because the callers already pass it — it is only needed now when
   * copying fails (then there is no green button, so the toast has to state the reason).
   *
   * `secret` marks material that must not rest in the clipboard: the phrase, an xprv/WIF, a shared
   * secret. For those the clipboard is emptied after `CLIPBOARD_CLEAR_MS` — but only if it still
   * holds exactly what we put there, so a value the user copied in the meantime is never touched.
   * Reading the clipboard needs permission; without it we say so instead of pretending.
   */
  public async copy(value: string, _labelKey: string, secret = false): Promise<void> {
    if (!value) {
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      this.copiedKey = value;
      if (this.copiedTimer) {
        clearTimeout(this.copiedTimer);
      }
      this.copiedTimer = setTimeout(() => {
        this.copiedKey = '';
        this.copiedTimer = null;
      }, 2000);
      if (secret) {
        this.scheduleClipboardClear(value);
      }
    } catch {
      this.notify('warn', this.i18n.tr('msg.copyBlocked'));
    }
  }

  /** Seconds a secret may sit in the clipboard before we try to take it back. */
  private static readonly CLIPBOARD_CLEAR_MS = 60_000;

  private scheduleClipboardClear(value: string): void {
    setTimeout(async () => {
      let stillOurs = true;
      try {
        stillOurs = (await navigator.clipboard.readText()) === value;
      } catch {
        // No read permission (desktop webview, locked-down browser). A seed in the clipboard is the
        // worse outcome, so clear anyway — the toast says it happened, and a value the user copied
        // in the meantime is only lost if that happened within these 60 seconds.
      }
      if (!stillOurs) {
        return;
      }
      try {
        await navigator.clipboard.writeText('');
        this.notify('info', this.i18n.tr('msg.clipboardCleared'));
      } catch {
        // Writing is blocked too: nothing we can do from here, and saying "cleared" would be a lie.
      }
    }, Generator.CLIPBOARD_CLEAR_MS);
  }

  public applyPathPreset(preset: PathPreset): void {
    this.path = this.bracketMode && preset.bracketPath ? preset.bracketPath : preset.path;
    this.plainPath = withoutBracket(this.path);
    this.rememberPath();
    this.pathListOpen = false;
    this.cancelPendingDerive();
    void this.refreshDerivation();
  }

  /** Focus opens the list, typing closes it — otherwise it covers what you are writing. */
  public openPathList(): void {
    this.pathListOpen = true;
  }

  public closePathList(): void {
    this.pathListOpen = false;
  }

  /**
   * Keeps the path of both modes in memory. A plain-mode edit drops the remembered scan range: it
   * belonged to the previous base path, and a toggle must not resurrect it.
   */
  private rememberPath(): void {
    // A different range is a different list: back to the first page.
    this.rangeLimit = 20;
    if (this.bracketMode) {
      this.bracketPath = this.path;
    } else {
      this.plainPath = this.path;
      this.bracketPath = '';
    }
  }

  /** While typing: coalesced, so a half-written path does not fire a derivation per keystroke. */
  public onPathTyping(event: Event): void {
    this.path = (event.target as HTMLInputElement).value;
    this.rememberPath();
    this.scheduleDerive();
  }

  /** On commit (Enter/blur): recalculates at once, with exactly the value the field shows. */
  public async onPathInput(event?: Event): Promise<void> {
    const field = event?.target as HTMLInputElement | undefined;
    if (field) {
      this.path = field.value;
    }
    this.rememberPath();
    this.cancelPendingDerive();
    await this.refreshDerivation();
  }

  /** The address path is relative, so changing it only needs a new derivation. */
  public onAddressPathTyping(event: Event): void {
    this.addressPath = (event.target as HTMLInputElement).value;
    this.scheduleDerive();
  }

  /** A preset row is the same input, only filled in — one derivation, no special path. */
  public useAddressPath(preset: string): void {
    this.addressPath = preset;
    this.addressPathListOpen = false;
    this.cancelPendingDerive();
    void this.refreshDerivation();
  }

  /** Focus opens the list, typing closes it — exactly as with the path above. */
  public openAddressPathList(): void {
    this.addressPathListOpen = true;
  }

  public closeAddressPathList(): void {
    this.addressPathListOpen = false;
  }

  /**
   * The caption of each path block is its fold: masking closes it (a path is not a key, so it is
   * put away rather than dotted), and this click opens it again while the rest stays masked.
   */
  public togglePath(): void {
    this.pathOpen = !this.pathOpen;
    if (!this.pathOpen) {
      this.closePathList();
    }
  }

  public toggleAddressPath(): void {
    this.addressPathOpen = !this.addressPathOpen;
    if (!this.addressPathOpen) {
      this.closeAddressPathList();
    }
  }

  public async onAddressPathInput(event?: Event): Promise<void> {
    const field = event?.target as HTMLInputElement | undefined;
    if (field) {
      this.addressPath = field.value;
    }
    this.cancelPendingDerive();
    await this.refreshDerivation();
  }

  /**
   * One field with a scan range ↔ two plain fields. Nothing is lost in either direction: the
   * field of the mode being left is kept, the field of the mode being entered comes back as it
   * was typed, and the derivation reruns at once instead of waiting for the debounce.
   */
  public toggleBracketMode(): void {
    this.bracketMode = !this.bracketMode;
    if (this.bracketMode) {
      this.plainPath = this.path;
      this.path = this.bracketPath || this.plainPath;
    } else {
      this.bracketPath = this.path;
      this.path = withoutBracket(this.path);
    }
    this.cancelPendingDerive();
    void this.refreshDerivation();
  }

  // ── import / JSON panel ────────────────────────────────────────────────────

  /**
   * Drag over the window: show the overlay and allow the drop. `preventDefault` is what makes a
   * drop possible at all — without it the webview keeps the file.
   */
  private onFileDragOver = (event: DragEvent): void => {
    if (!isFileDrag(event.dataTransfer)) {
      return;
    }
    event.preventDefault();
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = 'copy';
    }
    this.dragActive = true;
  };

  /**
   * Hides the overlay only when the pointer really left the window (`relatedTarget` is `null`
   * then); crossing from one element to the next must not make it flicker.
   */
  private onFileDragLeave = (event: DragEvent): void => {
    if (isFileDrag(event.dataTransfer) && !event.relatedTarget) {
      this.dragActive = false;
    }
  };

  private onFileDrop = (event: DragEvent): void => {
    event.preventDefault();
    this.dragActive = false;
    const file = event.dataTransfer?.files?.[0];
    if (file) {
      void this.importDroppedFile(file);
    }
  };

  /**
   * A dropped `0o.card-backup` file. It is read here rather than through `openBackupFile()` — that
   * one is the native (or `<input type=file>`) dialog, and a drop already **is** the file.
   *
   * Applied straight away **only while the form is still empty**: a drop must not silently replace
   * a phrase someone typed. In that case the pane shows what the file says and "Use this backup"
   * stays the operative click.
   */
  private async importDroppedFile(file: File): Promise<void> {
    if (!this.guardBackend() || this.importBusy) {
      return;
    }
    this.importOpen = true;
    this.imported = null;
    this.importError = '';

    if (!isJsonFile(file)) {
      this.importError = this.i18n.tr('import.notJson', { name: file.name });
      return;
    }

    this.importBusy = true;
    try {
      this.importText = await file.text();
    } catch (error) {
      this.importBusy = false;
      this.importError = error instanceof Error ? error.message : String(error);
      return;
    }
    this.importBusy = false;

    const parsed = await this.readImport();

    if (parsed?.hasMnemonic && this.filledWords === 0) {
      try {
        await this.applyImport();
      } catch (error) {
        this.importError = error instanceof Error ? error.message : String(error);
      }
    }
  }

  /** The Import button unfolds the paste field — there are no tabs any more. */
  public toggleImport(): void {
    this.importOpen = !this.importOpen;
    if (this.importOpen) {
      // Reading a file usually follows: focus the field the operator will paste into.
      setTimeout(() => document.getElementById('kg-import-text')?.focus(), 0);
    }
  }

  /** Opens/closes the code block. Opening rebuilds it, so it is never a stale read. */
  public toggleJson(): void {
    this.jsonOpen = !this.jsonOpen;
    if (this.jsonOpen) {
      void this.loadPreview(true);
    }
  }

  /** Unfolds and folds the derived ECDH values (the payment address sits in the bar). */
  public toggleEcdhOutputs(): void {
    this.ecdhOutputsOpen = !this.ecdhOutputsOpen;
  }

  /** The previewed JSON, or `''` while there is nothing to show. */
  public get previewJson(): string {
    // A stale preview must never outlive the phrase it was built from — the card is on screen
    // while the form is still being filled in.
    return this.canExport ? (this.preview?.json ?? '') : '';
  }

  public get previewFileName(): string {
    return this.preview?.fileName ?? '';
  }

  /**
   * Builds the JSON for the code block. `force` re-reads after an edit; without it the result of
   * an earlier run is kept, so closing and opening the block does not rebuild the same keys.
   */
  public async loadPreview(force = false): Promise<void> {
    if (!this.canExport) {
      this.preview = null;
      this.previewError = '';
      return;
    }
    if (!force && this.preview) {
      return;
    }
    this.previewBusy = true;
    this.previewError = '';
    try {
      this.preview = await this.buildBackup();
    } catch (error) {
      this.preview = null;
      this.previewError = error instanceof Error ? error.message : String(error);
    } finally {
      this.previewBusy = false;
    }
  }

  /** Copy what the View pane shows — the same string Export would write. */
  public async copyPreview(): Promise<void> {
    if (!this.previewJson) {
      return;
    }
    await this.copy(this.previewJson, 'view.title');
  }

  /** Typing (or pasting) into the text field: nothing is parsed until `readImport()` runs. */
  public onImportText(event: Event): void {
    this.importText = (event.target as HTMLTextAreaElement).value;
    if (this.imported || this.importError) {
      this.imported = null;
      this.importError = '';
    }
  }

  /** The file picker — native dialog in the shell, `<input type=file>` in a browser. */
  public async openImportFile(): Promise<void> {
    if (!this.guardBackend()) {
      return;
    }
    this.importBusy = true;
    try {
      const text = await api.openBackupFile();
      if (text !== null) {
        this.importText = text;
        await this.readImport();
      }
    } catch (error) {
      this.importError = String(error);
    } finally {
      this.importBusy = false;
    }
  }

  /**
   * Parses what is in the field. Validation is the core's, not this class's. Returns what came
   * out, so a caller that dropped a file can look at the result without re-reading the state.
   */
  public async readImport(): Promise<ImportedBackup | null> {
    if (!this.guardBackend() || !this.importText.trim()) {
      return null;
    }
    this.importBusy = true;
    try {
      this.imported = await api.importBackup(this.importText);
      this.importError = '';
    } catch (error) {
      this.imported = null;
      this.importError = String(error);
    } finally {
      this.importBusy = false;
    }
    return this.imported;
  }

  /**
   * Fills the form from the file: phrase, path and network. A watch-only file carries no phrase,
   * so there is nothing to derive — the button is disabled and the card says why.
   */
  public async applyImport(): Promise<void> {
    const imported = this.imported;
    if (!imported?.mnemonic) {
      return;
    }
    const parts = imported.mnemonic.normalize('NFKD').trim().toLowerCase().split(/\s+/u).filter(Boolean);
    if (!SUPPORTED_WORD_COUNTS.includes(parts.length)) {
      this.importError = this.i18n.tr('import.wordCount', { n: parts.length });
      return;
    }
    this.applyPhrase(parts);
    if (imported.path) {
      this.path = imported.path;
      this.rememberPath();
    }
    this.network = imported.network;
    this.publishNetwork();
    this.importError = '';
    await this.refreshDerivation();
    this.notify('ok', this.i18n.tr('import.applied'));
  }

  public clearImport(): void {
    this.importText = '';
    this.imported = null;
    this.importError = '';
  }

  // ── export ─────────────────────────────────────────────────────────────────

  public async saveBackup(): Promise<void> {
    if (!this.canExport) {
      return;
    }
    this.busy = true;
    try {
      const built = await this.buildBackup();
      this.backup = built;
      const savedTo = await api.save(built.fileName, built.json);
      this.backupSavedTo = savedTo ?? '';
      this.notify(
        savedTo ? 'ok' : 'info',
        savedTo ? this.i18n.tr('msg.saved', { n: savedTo }) : this.i18n.tr('msg.saveCancelled'),
      );
    } catch (error) {
      this.notify('error', String(error));
    } finally {
      this.busy = false;
    }
  }

  // ── BRC-42 payment key ─────────────────────────────────────────────────────

  public setSecurityLevel(level: string): void {
    this.ecdhSecurityLevel = level;
    this.scheduleEcdh();
  }

  public onEcdhInput(): void {
    this.scheduleEcdh();
  }

  /** Enter in the paymail field triggers the same lookup as the chevron. */
  public onPaymailKey(event: KeyboardEvent): void {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    void this.lookupPaymailKey();
  }

  /** Enter in the profile field commits it — the chevron next to it does the same. */
  public onEcdhProfileKey(event: KeyboardEvent): void {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    this.applyEcdhProfilePath();
  }

  public onEcdhProfileTyping(event: Event): void {
    this.ecdhProfilePath = (event.target as HTMLInputElement).value;
  }

  /** Focus opens the list, typing closes it — exactly as with the path fields above. */
  public openEcdhProfileList(): void {
    this.ecdhProfileListOpen = true;
  }

  public closeEcdhProfileList(): void {
    this.ecdhProfileListOpen = false;
  }

  /** A preset is the same field, only filled in — and committed like a typed path. */
  public useEcdhProfilePath(preset: string): void {
    this.ecdhProfilePath = preset;
    this.applyEcdhProfilePath();
  }

  /**
   * Commits the field: the committed text is what the card derives at. An empty field closes the
   * card again — the same place the old checkbox was, without a second control next to the path.
   */
  public applyEcdhProfilePath(): void {
    this.ecdhProfileListOpen = false;
    const typed = this.ecdhProfilePath.trim();
    if (!typed) {
      this.ecdhProfilePath = 'pki/';
      this.ecdhProfilePathApplied = '';
      this.ecdhPathsOpen = false;
      this.ecdhRun += 1;
      this.ecdhScanRun += 1;
      this.ecdh = null;
      this.ecdhError = '';
      this.ecdhScan = null;
      this.ecdhScanError = '';
      return;
    }
    this.ecdhProfilePath = typed.endsWith('/') ? typed : `${typed}/`;
    this.ecdhProfilePathApplied = this.ecdhProfilePath;
    if (this.ecdhTimer) {
      clearTimeout(this.ecdhTimer);
      this.ecdhTimer = null;
    }
    void this.refreshEcdh();
    void this.refreshEcdhScan();
  }

  /**
   * The invoice as it is hashed **right now** — always shown, because it is the only string that
   * matters. An index-shaped suffix (`[7]` or `7`) has already been turned into the child's
   * Base58 address; a literal suffix stands as typed.
   */
  public get invoicePreview(): string {
    const prefix = this.ecdhPrefix.trim();
    const suffix = (this.ecdhSuffixResolved || this.ecdhSuffix).trim();
    if (!prefix && !suffix) {
      return '';
    }
    const invoice =
      this.ecdhInvoiceFormat === 'raw'
        ? !prefix
          ? suffix
          : suffix
            ? `${prefix}/${suffix}`
            : prefix
        : `${this.ecdhSecurityLevel}-${this.ecdhProtocol.trim()}-${[prefix, suffix].filter(Boolean).join(' ')}`;
    const { random } = this.ecdhExtras;
    return [invoice, random].filter(Boolean).join('/');
  }

  /** The invoice line shrinks instead of wrapping — a broken string would be worse than a small one. */
  public get invoiceClass(): string {
    const length = this.invoicePreview.length;
    const size = length > 150 ? ' ecdh-invoice__value--xs' : length > 96 ? ' ecdh-invoice__value--sm' : '';
    return `ecdh-invoice__value${size}`;
  }

  /**
   * The **optional** segment — empty as long as the switch is off. Exactly the same rule the
   * core applies: an empty segment adds no `/`.
   */
  private get ecdhExtras(): { random: string } {
    return { random: this.ecdhRandomEnabled ? this.ecdhRandom.trim() : '' };
  }

  /** `true` once the random value really contributes bytes (switch on **and** a value present). */
  public get ecdhRandomActive(): boolean {
    return this.ecdhRandomEnabled && this.ecdhRandom.trim().length > 0;
  }

  /** Random segment on/off; switching it on immediately sets a CSPRNG value. */
  public onEcdhRandomToggle(): void {
    if (this.ecdhRandomEnabled && !this.ecdhRandom.trim()) {
      this.regenerateEcdhRandom();
      return;
    }
    this.scheduleEcdh();
  }

  /**
   * New random value (16 bytes, hex). The old one can no longer be recomputed afterwards — exactly
   * the property that sets this building block apart from prefix/suffix.
   */
  public regenerateEcdhRandom(): void {
    if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
      this.ecdhRandom = '';
      this.ecdhError = this.i18n.tr('ecdh.randomUnavailable');
      return;
    }
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    this.ecdhRandom = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    this.scheduleEcdh();
  }

  /** `true` while the scan's suffixes name a nonce slot (a pure index, nothing else). */
  public get ecdhScanHasNonceAddress(): boolean {
    return Boolean(this.ecdhScan?.entries[0]?.nonceAddress);
  }
  /** The invoice convention decides which fields matter — the invoice line below shows the result. */
  public setInvoiceFormat(format: 'brc29' | 'raw'): void {
    this.ecdhInvoiceFormat = format;
    this.scheduleEcdh();
  }

  /**
   * **Nur eine Beschriftung, keine Rechnung.** A und B sind derselbe BRC-42-Bau mit einem anderen
   * Counterparty-Schlüssel; die Adresse bleibt dieselbe, solange derselbe Schlüssel und dieselbe
   * Invoice im Feld stehen. Deshalb wird hier **nicht** neu abgeleitet.
   */
  public setPayerKeyMode(mode: 'nonce' | 'identity'): void {
    this.ecdhPayerKeyMode = mode;
  }

  public clearEcdh(): void {
    this.ecdhRun += 1;
    this.ecdhScanRun += 1;
    this.ecdhCounterparty = '';
    this.ecdhPaymail = '';
    this.ecdhPaymailName = '';
    this.ecdhPrefix = '';
    this.ecdhSuffix = EMPTY_SUFFIX;
    this.ecdhRandomEnabled = false;
    this.ecdhRandom = '';
    this.ecdh = null;
    this.ecdhError = '';
    this.ecdhScan = null;
    this.ecdhScanError = '';
  }

  /**
   * Fetches the identity key of a paymail (`bsvalias` → `pki`) and writes it into the
   * counterparty field. Deliberately a click and not an automatic step: otherwise the app would
   * query the network, and only the browser build can — the desktop app has no network.
   */
  public async lookupPaymailKey(): Promise<void> {
    const paymail = this.ecdhPaymail.trim();
    if (!looksLikePaymail(paymail)) {
      this.ecdhError = this.i18n.tr('ecdh.paymailInvalid');
      return;
    }
    if (isShellAvailable()) {
      this.ecdhError = this.i18n.tr('ecdh.paymailOffline');
      return;
    }
    this.ecdhLookupBusy = true;
    this.ecdhError = '';
    try {
      const identity = await resolvePaymail(paymail);
      this.ecdhCounterparty = identity.pubkey;
      this.ecdhPaymailName = identity.name;
      this.scheduleEcdh();
    } catch (error) {
      this.ecdhPaymailName = '';
      this.ecdhError = String(error instanceof Error ? error.message : error);
    } finally {
      this.ecdhLookupBusy = false;
    }
  }

  public togglePassphrase(): void {
    this.onPassphraseToggle();
  }

  /** The checkbox is bound, so this only reacts to its new value. */
  public onPassphraseToggle(): void {
    if (!this.usePassphrase) {
      this.passphrase = '';
    }
    this.scheduleDerive();
  }

  public onPassphraseInput(): void {
    this.scheduleDerive();
  }

  public dismissMessage(): void {
    if (this.messageTimer) {
      clearTimeout(this.messageTimer);
      this.messageTimer = null;
    }
    this.message = '';
  }

  /** The OS refused to hand the link to a browser / to 1o Studio. */
  public onLinkFailed = (): void => {
    this.notify('warn', this.i18n.tr('msg.linkFailed'));
  };

  // ── internals ──────────────────────────────────────────────────────────────

  private async buildBackup(): Promise<BackupOutput> {
    return api.buildBackup({
      mnemonic: this.mnemonic,
      passphrase: this.usePassphrase ? this.passphrase : '',
      path: this.path,
      network: this.network,
      format: this.format,
    });
  }

  private applyPhrase(parts: string[]): void {
    const normalized = parts.map(normalizeWord);
    if (SUPPORTED_WORD_COUNTS.includes(normalized.length) && normalized.length !== this.wordCount) {
      this.wordCount = normalized.length;
      this.words = wordFields(normalized.length, normalized);
    } else {
      this.words = wordFields(this.wordCount, normalized);
    }
    this.validation = null;
    this.allWordsSelected = false;
    this.closeSuggestions();
  }

  /**
   * Drops a pending coalesced derivation. The immediate paths (commit, toggle, preset) call this
   * first, so a debounced run with the *previous* text cannot land on top of the new result.
   */
  private cancelPendingDerive(): void {
    if (this.deriveTimer) {
      clearTimeout(this.deriveTimer);
      this.deriveTimer = null;
    }
  }

  private scheduleDerive(): void {
    this.cancelPendingDerive();
    this.deriveTimer = setTimeout(() => {
      this.deriveTimer = null;
      void this.refreshDerivation();
    }, 220);
  }

  private scheduleEstimate(): void {
    if (this.estimateTimer) {
      clearTimeout(this.estimateTimer);
    }
    this.estimateTimer = setTimeout(() => {
      this.estimateTimer = null;
      void this.refreshEstimate();
    }, 120);
  }

  private scheduleEcdh(): void {
    if (this.ecdhTimer) {
      clearTimeout(this.ecdhTimer);
    }
    this.ecdhTimer = setTimeout(() => {
      this.ecdhTimer = null;
      void this.refreshEcdh();
      void this.refreshEcdhScan();
    }, 320);
  }

  /** Ticking the scan box derives immediately; unticking drops the list. */
  public onEcdhScanToggle(): void {
    if (!this.ecdhScanEnabled) {
      this.ecdhScan = null;
      this.ecdhScanError = '';
    }
    this.scheduleEcdh();
  }

  /**
   * **Der Pfad, an dem die Identität wirklich liegt:** Node-Pfad aus Karte 2, dann der
   * Identitätsteil aus dem Profilfeld (`pki/1'/1'/` ⇒ `…/1'/1'/`). Die Schreibweise `pki/…` bleibt
   * erhalten, weil der Core sie ohnehin zu `m/…` normalisiert; verkettet wird **vor** der Ableitung,
   * damit Anzeige und Rechnung nie auseinanderlaufen (`ecdhPathTotal`).
   *
   * The core owns the spellings — the Zeta module walks the normalised form, and a typo is
   * reported here instead of deriving a different key.
   */
  private async identityPath(network: Network): Promise<string> {
    const profile = await api.derive({
      mnemonic: this.mnemonic,
      passphrase: this.usePassphrase ? this.passphrase : '',
      path: this.ecdhPathTotal,
      network,
    });
    return profile.path;
  }

  /**
   * `[7]` — or a bare `7` — names the child at index 7 below the profile path. `null` for
   * everything that is already a literal suffix (a page, a handle, an address).
   */
  private suffixIndex(raw: string): number | null {
    const match = raw.trim().match(/^\[?(\d+)\]?$/);
    if (!match) {
      return null;
    }
    const index = Number(match[1]);
    return Number.isSafeInteger(index) && index >= 0 ? index : null;
  }

  /**
   * The Base58 address of the nonce slot at `index` — the suffix the invoice actually carries.
   * Type index 2 is the ECDH suffix-nonce branch on both sides (`<profile>/2/<index>`).
   */
  private async suffixAddress(
    request: { mnemonic: string; passphrase: string },
    identityBase: string,
    index: number,
    network: Network,
  ): Promise<string> {
    const derived = await api.derive({ ...request, path: `${identityBase}/2/${index}`, network });
    return derived.address;
  }

  /**
   * The recovery listing: one row per index, same identity key and counterparty. Every suffix is
   * the Base58 address of `<profile>/<index>` — the same rule the invoice line follows, so a lost
   * payment can be rebuilt from the seed alone.
   */
  private async refreshEcdhScan(): Promise<void> {
    const run = ++this.ecdhScanRun;
    this.ecdhScan = null;
    this.ecdhScanError = '';

    if (!this.ecdhScanEnabled || !this.backendReady || !this.canExport || !this.paymentKeyEnabled) {
      return;
    }
    if (!this.ecdhCounterparty.trim()) {
      return;
    }

    const keyRequest = {
      mnemonic: this.mnemonic,
      passphrase: this.usePassphrase ? this.passphrase : '',
    };

    let identity: string;
    try {
      identity = await this.identityPath(this.network);
    } catch (error) {
      this.ecdhScanError = String(error);
      return;
    }
    if (run !== this.ecdhScanRun) return;
    const identityBase = identity.replace(/\/+$/, '');

    const base = {
      ...keyRequest,
      network: this.network,
      counterpartyPublicKey: this.ecdhCounterparty,
      securityLevel: Number(this.ecdhSecurityLevel),
      protocolId: this.ecdhProtocol,
      prefix: this.ecdhPrefix,
      invoiceFormat: this.ecdhInvoiceFormat,
      ...this.ecdhExtras,
    };

    const from = this.scanNumber(this.ecdhScanFrom, 0);
    const requested = Math.max(1, this.scanNumber(this.ecdhScanCount, 10));
    const count = Math.min(requested, 2000);
    const entries: EcdhRangeAddresses['entries'] = [];

    try {
      for (let index = from; index < from + count; index += 1) {
        const suffix = await this.suffixAddress(keyRequest, identityBase, index, this.network);
        const derived = await api.deriveEcdh({ ...base, path: identity, suffix });
        if (run !== this.ecdhScanRun) return;
        entries.push({
          index,
          suffix,
          invoice: derived.invoice,
          nonceAddress: '',
          address: derived.address,
          publicKey: derived.publicKey,
          privateKeyWif: derived.privateKeyWif,
        });
      }
      this.ecdhScan = {
        prefix: this.ecdhPrefix.trim(),
        suffixTemplate: `${this.ecdhProfilePathApplied}/{i}`,
        protocolId: this.ecdhProtocol,
        securityLevel: Number(this.ecdhSecurityLevel),
        nonceBasePath: identity,
        identityPublicKey: '',
        counterpartyPublicKey: this.ecdhCounterparty,
        entries,
        total: requested,
        limit: count,
      };
    } catch (error) {
      this.ecdhScanError = String(error);
    }
  }

  /**
   * Why a running scan has no rows — ECDH needs **both** keys, so without the counterparty (on a
   * recovery: the sender's) no address exists at all. Silence there looks like a broken button.
   * A missing prefix is not blocking, but it walks a namespace no flow uses, so it is said too.
   */
  public get ecdhScanBlocked(): '' | 'counterparty' | 'prefix' {
    if (!this.ecdhScanEnabled) {
      return '';
    }
    if (!this.ecdhCounterparty.trim()) {
      return 'counterparty';
    }
    if (!this.ecdhPrefix.trim()) {
      return 'prefix';
    }
    return '';
  }

  private scanNumber(value: string, fallback: number): number {
    const parsed = Number.parseInt(value.trim(), 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
  }

  private async refreshEcdh(): Promise<void> {
    const run = ++this.ecdhRun;
    this.ecdh = null;
    this.ecdhError = '';
    this.ecdhSuffixResolved = '';

    if (!this.backendReady || !this.canExport || !this.paymentKeyEnabled) {
      return;
    }

    // The network is the shell's (the flipper in the header) — one switch for the whole page.
    const network = this.network;
    const keyRequest = {
      mnemonic: this.mnemonic,
      passphrase: this.usePassphrase ? this.passphrase : '',
    };

    // The identity lives **below the node path**: card 2's path first, then the profile segment
    // (`pki/1'/1'/` ⇒ `…/1'/1'/`). `ecdhPathTotal` is the single place that composes it, so the
    // three lines in the card can never say something different from what is derived here.
    let identity: string;
    try {
      identity = await this.identityPath(network);
    } catch (error) {
      this.ecdhError = String(error);
      return;
    }
    if (run !== this.ecdhRun) return;
    const identityBase = identity.replace(/\/+$/, '');

    // An index-shaped suffix (`[7]`, `7`) is shorthand for the child at that index: the invoice
    // carries its Base58 address, never the brackets. A literal suffix stands as typed.
    let suffix = this.ecdhSuffix.trim();
    const index = this.suffixIndex(suffix);
    if (index !== null) {
      try {
        suffix = await this.suffixAddress(keyRequest, identityBase, index, network);
      } catch (error) {
        this.ecdhError = String(error);
        return;
      }
      if (run !== this.ecdhRun) return;
      this.ecdhSuffixResolved = suffix;
    }

    // The invoice line needs no counterparty — it is text. Only the payment key does.
    if (!this.ecdhCounterparty.trim()) {
      return;
    }

    const base = {
      ...keyRequest,
      network,
      counterpartyPublicKey: this.ecdhCounterparty,
      securityLevel: Number(this.ecdhSecurityLevel),
      protocolId: this.ecdhProtocol,
      prefix: this.ecdhPrefix,
      invoiceFormat: this.ecdhInvoiceFormat,
      ...this.ecdhExtras,
    };

    try {
      const derived = await api.deriveEcdh({ ...base, path: identity, suffix });
      if (run !== this.ecdhRun) return;
      this.ecdh = derived;
    } catch (error) {
      this.ecdhError = String(error);
    }
  }

  /**
   * The address list of a bracket range. Only the bracket mode has one, and only when the path
   * carries a range: everything else clears it. Like the address row it runs in its own try, so a
   * typo in the range cannot blank the xprv above.
   */
  private async refreshRange(request: {
    mnemonic: string;
    passphrase: string;
    network: Network;
    path: string;
  }): Promise<void> {
    if (!this.bracketMode || !hasBracket(this.path)) {
      this.clearRange();
      return;
    }
    try {
      const listed = await api.deriveRange({ ...request, limit: this.rangeLimit });
      this.rangeAddresses = listed.addresses;
      this.rangeBase = listed.base;
      this.rangeTotal = listed.total;
      this.rangeError = '';
    } catch (error) {
      this.clearRange();
      this.rangeError = String(error);
    }
  }

  private clearRange(): void {
    this.rangeAddresses = [];
    this.rangeBase = '';
    this.rangeTotal = 0;
    this.rangeError = '';
  }

  /** One more page of rows for the same range — no other calculation is touched. */
  public async showMoreRange(): Promise<void> {
    this.rangeLimit += 20;
    await this.refreshDerivation();
  }

  private async refreshEstimate(): Promise<void> {
    if (!this.backendReady || this.entropyMethod === 'system') {
      this.estimateBits = 0;
      return;
    }
    try {
      this.estimateBits = await api.estimateBits(this.entropyMethod, this.entropyPayload);
    } catch {
      this.estimateBits = 0;
    }
  }

  private async refreshDerivation(): Promise<void> {
    this.backup = null;
    this.backupSavedTo = '';

    if (this.filledWords !== this.wordCount) {
      this.validation = null;
      this.derived = null;
      this.addressKey = null;
      this.addressPathError = '';
      this.clearRange();
      this.ecdh = null;
      this.ecdhScan = null;
      return;
    }
    if (!this.backendReady) {
      return;
    }

    try {
      const validation = await api.validate(this.mnemonic, this.importedWordlist?.apiWords);
      this.validation = validation;
      if (!validation.valid) {
        this.derived = null;
        this.addressKey = null;
        this.clearRange();
        this.notify('warn', validation.error ?? this.i18n.tr('msg.invalid'));
        return;
      }
      const request = {
        mnemonic: this.mnemonic,
        passphrase: this.usePassphrase ? this.passphrase : '',
        network: this.network,
      };
      this.derived = await api.derive({ ...request, path: this.path });
      // The address path is a derivation of its own: a typo there must not blank the xprv, so
      // it runs in its own try and keeps its message next to its field. `basePath` turns
      // `path/0/0/` into `m/44'/0'/0'/0/0` inside the core; in bracket mode the same field
      // carries the scan range, and the core flattens `[0:0;1:0]` to `…/0/0`. Without a bracket
      // the bracket mode falls back to the address path, so toggling never changes the keys.
      //
      // `bracketChild` is on for **both** branches: a range typed into the address path itself
      // (`path/[0:0-5;1:5]`) is flattened to its first point instead of being silently dropped —
      // dropping it would have derived the master key and called it "the address".
      try {
        this.addressKey =
          this.bracketMode && hasBracket(this.path)
            ? await api.derive({ ...request, path: this.path, bracketChild: true })
            : await api.derive({
                ...request,
                path: this.addressPath,
                basePath: withoutBracket(this.path),
                bracketChild: true,
              });
        this.addressPathError = '';
      } catch (error) {
        this.addressKey = null;
        this.addressPathError = String(error);
      }
      await this.refreshRange({ ...request, path: this.path });
      if (this.messageKind !== 'error') {
        this.message = '';
      }
      await this.refreshEcdh();
      await this.refreshEcdhScan();
      // Keep the code block in step with the form, so the file can be read before anything is
      // saved. Only while it is unfolded — a collapsed card shows just filename and size.
      if (this.jsonOpen) {
        await this.loadPreview(true);
      }
    } catch (error) {
      this.derived = null;
      this.notify('error', String(error));
    }
  }

  private updateSuggestions(index: number): void {
    // Masked mode has no word list: it would show the words it filters by, so the eye would hide
    // the field and the dropdown would hand the phrase back.
    if (!this.revealed) {
      this.closeSuggestions();
      return;
    }
    const value = this.words[index]?.value ?? '';
    if (this.importedWordlist) {
      if (!value || isCustomWord(value, this.importedWordlist.words)) {
        this.closeSuggestions();
        return;
      }
      this.suggestions = suggestCustomWord(value, this.importedWordlist.words);
      this.activeWord = this.suggestions.length > 0 ? index : -1;
      this.suggestionIndex = 0;
      return;
    }
    const otherWords = this.words.filter((_, wordIndex) => wordIndex !== index).map(word => word.value);
    const language = this.validation?.language ?? inferLanguage(otherWords, this.generationLanguage);
    if (!value || isWord(value, language)) {
      this.closeSuggestions();
      return;
    }
    this.suggestions = suggest(value, language);
    this.activeWord = this.suggestions.length > 0 ? index : -1;
    this.suggestionIndex = 0;
  }

  private closeSuggestions(): void {
    this.suggestions = [];
    this.activeWord = -1;
    this.suggestionIndex = 0;
  }

  private cancelPendingBlur(): void {
    if (this.blurTimer) {
      clearTimeout(this.blurTimer);
      this.blurTimer = null;
    }
  }

  /**
   * The highlighted row is rendered as a class, so the scroll has to wait for the binding to
   * flush — otherwise a long list would move the highlight out of view.
   */
  private revealActiveSuggestion(): void {
    setTimeout(() => {
      document.querySelector('.suggestions__item.is-active')?.scrollIntoView({ block: 'nearest' });
    }, 0);
  }

  private focusWord(index: number): void {
    const element = document.getElementById(`kg-word-${index}`) as HTMLInputElement | null;
    element?.focus();
    element?.select();
  }

  private guardBackend(): boolean {
    if (this.backendReady) {
      return true;
    }
    this.notify('error', this.i18n.tr('msg.noBackend'));
    return false;
  }

  /** The toast clears itself — two seconds, like the green copy button. */
  private messageTimer: ReturnType<typeof setTimeout> | null = null;

  private notify(kind: MessageKind, message: string): void {
    this.messageKind = kind;
    this.message = message;
    if (this.messageTimer) {
      clearTimeout(this.messageTimer);
    }
    this.messageTimer = setTimeout(() => {
      this.message = '';
      this.messageTimer = null;
    }, 2000);
  }
}
