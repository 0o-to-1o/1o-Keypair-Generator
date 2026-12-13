# Review guide

A reading order for someone who wants to check this app rather than use it. Everything that can be
wrong about "where does a wallet's key come from" is in `core-rust/`; everything else is plumbing.

Budget: the six modules in `core-rust/` are ~2100 lines including tests (about 700 of them are the
tests). The Tauri shell is ~300 lines.

## 1. The claim

> Given a phrase, this app derives exactly the keys BIP-39 and BIP-32 describe — on any path, on
> mainnet and testnet — and it will not invent entropy, storage or network access on the side.

Each line of that sentence has a file:

| Claim                                                                                    | File                                  | Prove it                                                                                                                                          |
| ---------------------------------------------------------------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Every bundled BIP-39 wordlist is official and in the official order                      | `core-rust/data/*.txt`                | `the_english_wordlist_is_the_official_one`, `every_bundled_wordlist_is_valid_and_nfkd`, and `every_official_wordlist_round_trips_and_is_detected` |
| Entropy becomes the right words                                                          | `core-rust/src/bip39.rs`              | two official vectors (`00…`, `7f…`)                                                                                                               |
| A wrong phrase is refused, with the word named                                           | `core-rust/src/bip39.rs`              | `a_changed_word_breaks_the_checksum`, `unknown_words_are_named_with_their_position`                                                               |
| The seed matches other wallets byte for byte                                             | `core-rust/src/bip39.rs`              | Trezor vector + NFKD case                                                                                                                         |
| Derivation matches BIP-32                                                                | `core-rust/src/derive.rs`             | vector 1 master **and** `m/0'`, xprv and xpub, fingerprint `3442193e`                                                                             |
| xpub is a real neuter, not a re-encoded xprv                                             | `core-rust/src/derive.rs`             | `the_xpub_carries_the_public_key_of_the_xprv`                                                                                                     |
| Address and WIF are correct                                                              | `core-rust/src/derive.rs`             | `the_reference_phrase_yields_the_reference_keys` (values from an independent implementation)                                                      |
| BRC-42 payment keys are correct                                                          | `core-rust/src/ecdh.rs`               | all ten official BRC-42 vectors + `both_sides_derive_the_same_keypair`                                                                            |
| BRC-43/BRC-29 invoice is built the standard way                                          | `core-rust/src/ecdh.rs`               | `the_invoice_follows_brc29_shape`                                                                                                                 |
| The **raw** invoice (`prefix/suffix`) — the one 0o hashes — derives the wallet's address | `core-rust/src/ecdh.rs`               | `the_raw_invoice_is_the_one_the_wallet_hashes`, and `0o-frontend` › `ecdh-tx-recovery.test.ts` (same vector, other language)                      |
| A suffix scan row equals the single derivation of that suffix                            | `core-rust/src/ecdh.rs`               | `a_scan_row_is_the_single_derivation_of_its_suffix`                                                                                               |
| Entropy can be contributed but cannot be weakened                                        | `core-rust/src/entropy.rs`            | `replace_mode_refuses_weak_user_entropy`, `mix_mode_*`                                                                                            |
| The export cannot leak more than the chosen format                                       | `core-rust/src/backup.rs`             | `non_hd_contains_no_secret_at_all`                                                                                                                |
| The UI does no cryptography                                                              | `src/services/keypair-api.ts`         | the file only calls `invoke`                                                                                                                      |
| The web layer has no privileges                                                          | `src-tauri/capabilities/default.json` | `core:default` only                                                                                                                               |

## 2. Read in this order

1. **`core-rust/src/lib.rs`** (30 lines) — what the crate is and is not.
2. **`core-rust/src/bip39.rs`** — encode, decode, seed. This is where "is the phrase right" is decided.
   Note the two deliberate details: `WORDLIST` asserts on first use, and both mnemonic and
   passphrase are NFKD-normalised before use.
3. **`core-rust/src/entropy.rs`** — the Coldcard lesson. `resolve()` is the only function that produces
   entropy, and the two modes are explicit.
4. **`core-rust/src/derive.rs`** — path normalisation (including the wallet's `m/0/[0:0;1:0]` form),
   the fixed fingerprint, neutering, `hash160`, WIF.
5. **`core-rust/src/ecdh.rs`** — BRC-42. Three details decide interop (compressed point as HMAC key,
   big-endian scalar, invoice = `level-protocol-prefix suffix`); the vectors pin all three.
   The **invoice itself is convention, not arithmetic**: `invoiceFormat: 'raw'` builds
   `<prefix>/<suffix>`, which is what the 0o wallet and paymail service hash — same keys, a
   different address. `derive_range` is the recovery listing (one row per suffix, seed hashed
   once); it must stay the same arithmetic as `derive`, row for row.
6. **`core-rust/src/backup.rs`** — the JSON. Small, but it is the file that ends up on disk.
7. **`core-rust/src/vault.rs`** — the `0o.vault` report: the same key, written out to be read (and
   explained) rather than imported. It must derive nothing on its own — every number comes from
   `derive`, and `read_me` must never grow a claim the file does not support.
8. **`src-tauri/src/commands.rs`** — argument shapes and error mapping, no logic.
9. **`src-tauri/src/lib.rs`** / **`main.rs`** — plugin list (dialog; `opener` is used as a plain
   Rust function, its IPC commands are never exposed), command registration.
10. **`src/app.ts`** — UI state. If a bug here can only make the screen wrong, it is not a key bug;
    check that no key material is derived or transformed here.

## 3. Things a reviewer should push on

These are the places where a design decision was made, not just code written:

- **`replace` mode with dice/coin/pointer hashes the input.** `SHA-256(serialized)` truncated to the
  needed length, instead of the base-6 accumulator the 0o frontend uses. Reason: the output is
  uniform for ≥ 128 bit of input, and it is auditable in five lines. If you think the accumulator is
  the better model, this is the line to argue with.
- **Hex + `replace` uses the bytes verbatim**, and therefore requires _exactly_ 16/20/24/28/32
  bytes. Silently truncating or hashing would make the result differ from what the user typed.
- **NFKD is applied** (BIP-39 requires it). The 0o wallet's legacy path deliberately skips it for
  backwards compatibility; this app is new, so it follows the spec. For ASCII passphrases the
  results are identical either way.
- **The `0o.card-backup` `[0:0;1:0]` suffix is written even though one key is derived.** It makes
  the file the root of an HD card for the wallet instead of a stray key. `m/0/` becomes
  `m/0/[0:0;1:0]`.
- **Zeroisation is best-effort, and that is a review point.** `zeroize` clears the BIP-32 payload on
  `Drop` (`bip32.rs`), scoped secp256k1 handles go through `non_secure_erase`, and seeds, salts,
  HMAC output and the WIF payload live in `Zeroizing`. What this does **not** cover: copies the
  compiler or `secp256k1` make, `String`s (mnemonic, passphrase, xprv, WIF), and everything that
  crosses into JavaScript — a JS string cannot be wiped. See `SECURITY.md`, "Out of scope".
- **The seed can come from a second backend, and every derivation checks it.**
  `VITE_KEYPAIR_BACKEND=zeta` (`npm run keypair:web:dev:zeta`) sends the mnemonic through the Zeta module
  (`src/services/zeta-backend.ts`), then derives **twice** — once from the Zeta seed, once from the
  phrase on Rust — and throws with both addresses if they differ, instead of showing either. The
  reason to keep it is the check, not the speed: it is the only place where two independent
  implementations of a wallet's first step run against the same input on the user's machine.
- **BIP-32 is implemented here, not delegated.** `nour` 1.0.2 wrote the parent fingerprint as
  `SHA256d(pubkey)[0..4]` (the spec wants `HASH160`) and had to be corrected per level; the crate
  also pulls a socket stack, which does not build for `wasm32`. The 78-byte payload and the four
  rules now live in [`core-rust/src/bip32.rs`](../core-rust/src/bip32.rs) and are pinned by BIP-32 vector 1.
  The trade-off is honest: 200 lines to review instead of a dependency to trust — and the browser
  build becomes possible at all.

## 4. Run only the crypto

```bash
cargo test -p keypair-generator-core              # all 56
cargo test -p keypair-generator-core bip39        # one module
cargo test -p keypair-generator-core -- --nocapture
```

No WebView, no Node, no Android SDK, no network. On a machine with only `rustc`/`cargo`, this is the
whole review loop.

## 5. Reproduce something outside this repo

The strongest check is to leave the codebase. For example:

```bash
# any independent BIP-39 tool: same phrase, same seed, same xprv at m/0'
python3 - <<'PY'
import hashlib
mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
print(hashlib.pbkdf2_hmac("sha512", mn.encode(), b"mnemonic", 2048, 64).hex())
PY
```

Compare with the seed the app derives for the same phrase (the `m_extended_privkey` in an `HD`
export, or the vector in `derive::tests`). If those disagree, stop — nothing else matters.

## 6. Where the documentation lives

The app explains every step it takes (randomness, the word list, paths, ECDH) — on its own page,
reachable through the **𝔻** in the brand flipper. Those texts are **content, not chrome**:

- `src/pages/docs/data/documentation.ts` — one bundle per language (`en`, `de`, `fr`, `es`,
  `american_revolutioneers`), each with a `title`, an `intro`, the `backLabel` and the five steps
  `entropy`, `mnemonic`, `derivation`, `ecdh`, `backup`. A step has a `summary` (its heading),
  sections with a heading, paragraphs and optional bullets. Backticks inside a paragraph render
  monospace (`m/0'/3'`, `crypto.getRandomValues`).
- Labels live in `translations/<locale>.json` beside their owning module. A page of prose would bury
  UI labels, so nothing long-form goes there (`toolbar.documentation` is just the button label).
- A language without a bundle falls back to English instead of showing empty boxes
  (`docsFor()`); the picker's `kg:locale-changed` event is what makes the prose follow the UI.

When you add a step: add it to **every** bundle, or start with English and let the others fall
back — a missing step renders nothing, not an error.

## 7. Where the code lives

```
src/app.ts | app.html | app.scss          shell: title bar, .app frame, reveal state, page choice
src/pages/generator/generator.ts|.html|.scss   the generator: mnemonic, derivation, ECDH, backup
src/pages/generator/translations/<locale>.json  the generator's labels
src/components/brand-flipper/translations/      network labels for the flipper
src/components/title-bar/translations/          window-control labels
src/components/toolbar/translations/            toolbar labels
src/pages/docs/docs.ts|.html|.scss        the documentation page
src/services/theme-service.ts              palette: one class on <body> (theme-<name>)
src/services/design-system-service.ts      drawing: one class on <html> (design-classic|design-modern)
src/styles/design-modern.scss              the Modern layer, inert without html.design-modern
src/components/design-system-switcher/     the two-entry picker in the toolbar
src/i18n/locales.ts                       locale metadata, selection and formatting
src/i18n/resources.ts                     discovers and merges module bundles for i18next
src/pages/docs/data/documentation.ts                 long-form documentation (content, not chrome)
```

The split rule is "a string lives where it is used": `app.name` and `app.tagline` belong to the
generator, `toolbar` labels to the toolbar, `common` to the generator, `network` to the brand flipper,
and `window` to the title bar. `src/i18n/resources.ts` deep-merges module dictionaries, so a module
can be dropped or added without maintaining a central import list.

Two pages, no router: both are plain Aurelia components (`<generator>`, `<docs>`) and the shell
shows one of them (`page`). Navigation is one window event, `kg:navigate` — the 𝔻 button in the
brand flipper asks for `docs`, the back button (and 𝔻 again) asks for `generator`. Both pages
receive `revealed`/`on-toggle-reveal` from the shell because the title bar lives there.

## 8. Two axes, not one

The app has **two independent choices** about how it looks, and they must not be merged:

|                 | Theme                                   | Design system                                                 |
| --------------- | --------------------------------------- | ------------------------------------------------------------- |
| What it decides | the palette                             | the drawing (corners, line weight, which type carries values) |
| Where it lives  | `body.theme-<name>`                     | `html.design-<name>`                                          |
| Service         | `services/theme-service.ts`             | `services/design-system-service.ts`                           |
| Storage key     | `kg:theme`                              | `kg:design-system`                                            |
| Values          | black, dark, burned paper, light, white | Classic (own), Modern (Sculta)                                |

Because the axes are separate, "Modern + Dark" is a valid combination and neither file has to know
about the other. `styles/design-modern.scss` therefore contains **no colour**: every line is mixed
from `--text`, every surface is a theme token. Its custom properties hang off `html.design-modern
body`, not `<html>` — `--text` is set by `body.theme-*`, and a custom property resolves `var()` at
its own element, so a variable on `<html>` would read an empty `--text` and draw nothing.

Both services are applied in `main.ts` **before** Aurelia starts: each is one class swap, and
without it the first paint shows the other choice. `DesignSystemService` also supports a hover
preview (the picker paints the other system while the pointer is on the entry and restores the
committed one when it leaves) — that is the whole reason it keeps a `committed` value next to
`current`.
