# Security policy

This is a **key generator**: whoever reads the phrase reads the money. Treat every bug report
about derivation, entropy or export as security-relevant.

## Supported versions

`0.6.x` — the current release line. It is the first line whose key derivation can run on the Zeta
backend as well as on the Rust core (`npm run keypair:web:dev:zeta`, see "The Zeta derivation path" below);
`0.5.x` is the previous line and stays supported. Every earlier build was a test-channel artefact of
the same project.

## Reporting a vulnerability

Open an issue at `https://github.com/0o-to-1o/1o-Keypair-Generator/issues` (or the GitLab mirror) and
say only that you have a security report — do **not** post details that include a real seed.

**Never paste a real seed phrase, xprv, WIF or backup file into an issue, a chat or a screenshot.**
Reproduce with a phrase you generated for testing (for example the all-`abandon` vector from the
tests).

## Threat model

### In scope

| Threat                                                    | Mitigation                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Where                                                                                                                         |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| Weak entropy → guessable seed (the Coldcard 2021 failure) | The default source is the OS CSPRNG (`getrandom`). User entropy is _mixed_ by hashing and XOR, never replacing the CSPRNG unless the user explicitly asks — and then ≥ 128 bit is enforced. A failing entropy source aborts the request; there is no silent fallback.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | [`core-rust/src/entropy.rs`](core-rust/src/entropy.rs)                                                                        |
| Two implementations of the same derivation                | BIP-39 **and** BIP-32 are implemented once in Rust (`core-rust/src/bip39.rs`, `core-rust/src/bip32.rs`); the browser build runs that same code as WebAssembly, and `npm run check:wasm` pins the vectors against the artefact. The UI derives nothing. On the Zeta path the two implementations exist on purpose and are **cross-checked** — seed and public key must agree, or no key is shown (see below).                                                                                                                                                                                                                                                                                                                                                                                                       | `core-rust/`, `core-zeta/`, `src/services/keypair-api.ts`                                                                     |
| A mistyped phrase silently producing a different wallet   | The checksum is verified before anything is derived, and the failing word is named.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `bip39::mnemonic_to_entropy`                                                                                                  |
| A non-standard xprv that other wallets reject             | Official BIP-32 vector 1 is pinned for master **and** `m/0'`, including the parent fingerprint.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `derive::tests`                                                                                                               |
| Data leaving the machine                                  | No network stack is used, no telemetry, no update check. The web layer holds no filesystem, network or shell permission; the only write path for user data is the save dialog opened from Rust — the one thing the shell keeps on its own is the screen-recording switch (`capture.json`, one boolean, no phrase material). The two brand links are the single outbound path: an explicit click hands a **name** (`site` / `studio`) to Rust, which maps it to `https://0o-to-1o.pro/` or `bitcoin://` and lets the **operating system** open it — the app never navigates and never connects.                                                                                                                                                                                                                     | `src-tauri/capabilities/default.json`, `commands::save_backup`, `commands::open_brand_target`, `capture_pref`                 |
| A compromised dependency                                  | The dependency set is deliberately tiny (see `cargo tree`): `secp256k1`, `zeroize`, `sha2`/`ripemd`/`hmac`/`pbkdf2`, `bsv58`, `getrandom`, `serde`. No networking crate, no async runtime, no wallet framework — the WebAssembly build would not compile with one. The Zeta module is linked from vendored sources with the pinned `zetac`; the current artefact declares exactly one host import (`env.snprintf`, for the vendored text helpers) and the page implements only `%c`/`%d`/`%ld`/`%0Nx` for it — anything else throws instead of writing garbage. The next module build removes even that (the record reader uses `schar`).                                                                                                                                                                          | `core-rust/Cargo.toml`, `core-zeta/build.sh`, `src/services/zeta-backend.ts`                                                  |
| The phrase ends up in a screen recording or screenshot    | The window is excluded from capture: `contentProtected` **and** an explicit `set_content_protected(…)` at startup — Windows `WDA_EXCLUDEFROMCAPTURE` (invisible to every recorder/screenshot tool, 10 2004+), macOS `NSWindow.sharingType = .none`. Android has no Tauri equivalent and sets `FLAG_SECURE` on the activity. Protection is the default and the toolbar can switch it off for a demo; that choice is **stored** in `capture.json` next to the app data (one field, `allowCapture` — the same file 1o Studio writes), so it survives a restart. A missing or damaged file means protected (fail closed); a debug build can additionally start unprotected with `O0_ALLOW_CAPTURE=1` (desktop) or its debuggable APK (Android) so the app's own flows can be filmed. Linux/GTK has no API — see below. | `src-tauri/tauri.conf.json`, `src-tauri/src/lib.rs`, `src-tauri/src/capture_pref.rs`, `scripts/lib/android-capture-guard.mjs` |

### Out of scope (documented, not solved)

- **A compromised operating system.** Malware with process access can read the phrase from memory,
  hook the clipboard or capture the screen.
- **Memory zeroisation is partial — and now wider than "nothing".** Wiped on every path: the Zeta
  module's whole bump-arena window after **each** entry point (`wipeArena` in `zeta-backend.ts` — the
  seed, the PBKDF2 salt, the xprv and every intermediate key live there), the caller's own input and
  output buffers in the same `finally`, the Zeta runtime's freed allocations, and the Rust secrets
  `zeroize` covers (extended-key payloads, HMAC/tweak buffers, the scoped secp256k1 handles). Not
  covered: JavaScript strings (immutable by design — the phrase arrives as one and the xprv must be
  displayed as one), the `String`/`Vec` copies `wasm-bindgen` makes on the way in, and anything the
  OS keeps. Closing the window ends the process, which is the practical answer for a generator.
- **Secrets cross into the UI runtime.** The app must display and copy mnemonics, WIFs and derived
  ECDH values, so those results cross the Rust/WASM boundary into JavaScript. A compromised
  same-origin script, extension, devtools session or heap snapshot can read them. Eliminating that
  exposure requires a different secret-display architecture; clearing references in JavaScript
  cannot guarantee erasure.
- **Zeta is not production-ready for secret scalar operations.** Its scalar multiplication
  (`pj_mul`, `pj_mul_g`, `pt_mul_g_tbl`) has secret-dependent branches and runtime, and it runs on
  the private key in BIP-32 `CKDpriv`, address derivation and BRC-42 ECDH. PBKDF2/HMAC/SHA-512 —
  i.e. mnemonic → seed — are data-independent and fine. ECDSA signing (`n_inv_fast`) is
  variable-time too; this app never signs. See `core-zeta/README.md` for the per-function split.
- **The Zeta path is the derivation now, Rust is the check.** `npm run keypair:web:dev:zeta` hashes the
  phrase, derives the record and formats `xprv`/`xpub`/address on Zeta (`mz_bip39_seed`,
  `mz_derive_key`); Rust derives the same thing and all six fields must agree or nothing is shown.
  The Zeta buffer lives in a second WebAssembly instance in the same page as the UI, it is wiped after
  every call, and the curve step it performs is the variable-time one described above. Released
  builds keep the switch off (`VITE_KEYPAIR_BACKEND` unset, `public/zeta/` is a git-ignored dev
  artefact).
- **The clipboard is cleared, but not guaranteed.** The phrase, an `xprv`, a WIF, a shared secret and
  an imported key string are emptied from the clipboard **60 seconds** after copying. When the browser
  allows reading the clipboard, the value is only cleared if it still holds exactly what we put
  there; when it does not (most webviews, locked-down browsers), it is cleared unconditionally — a
  seed left in the clipboard is the worse outcome, and the toast says it happened. What this cannot
  cover: clipboard managers that keep history, another process reading the value within those 60
  seconds, and a blocked `writeText` (then the value stays and nothing is claimed).
- **Other people's recorders — on Linux there is no OS switch.** The capture protection keeps
  _other_ software from recording the window: Windows `WDA_EXCLUDEFROMCAPTURE` (invisible to every
  recorder, screenshot tool and the task-switcher preview, 10 2004+), macOS
  `NSWindow.sharingType = .none`, Android `FLAG_SECURE`. On Linux/GTK/WebKitGTK **no such API
  exists**, so the Linux build cannot exclude itself; the toolbar offers no switch there instead of a
  placebo (`CAPTURE_SWITCHABLE = windows ∨ macos`, so `supported: false` and no button). The layer
  that works on every platform, Linux included, is the reveal toggle: `xprv`, WIF, shared secret and
  imported key string render as bullets until the eye is pressed. **A phone pointed at the screen is
  a camera**, and that is out of scope by definition.
- **Physical access** to an unlocked machine.
- **Supply chain of the build machine** — the released binaries are built on ours. If that matters
  to you, build from source (see README) and compare the SHA-256.

## The Zeta derivation path (0.6)

Since 0.6 the repository ships **two** derivation backends, and the Zeta one is a real path, not a
stub. What each side owns:

| Step                                       | Rust core (`core-rust/`)     | Zeta module (`core-zeta/`)                |
| ------------------------------------------ | ---------------------------- | ----------------------------------------- |
| entropy → mnemonic, checksum, word mapping | yes                          | indices + checksum only                   |
| mnemonic + passphrase → 64-byte seed       | yes                          | **yes** (`mz_bip39_seed`)                 |
| seed → child public key at a path          | yes                          | **yes** (`mz_derive_pubkey`)              |
| `xprv` / `xpub` / address, depth, fp       | yes                          | **yes** (`mz_derive_key`, record as text) |
| BRC-42 payment key (one derivation)        | yes                          | **yes** (`mz_ecdh`)                       |
| suffix scan (up to 2 000 rows)             | yes                          | **yes** (`mz_ecdh_range`)                 |
| backup / vault files                       | yes (permanently, see below) | no                                        |

How the app uses it (`npm run keypair:web:dev:zeta`): Zeta hashes the phrase, derives the key record and
formats `xprv`, `xpub` and the address itself, and derives the single BRC-42 payment key
(`shared`, `tweak`, payment point, both addresses). Rust derives the same thing from the same phrase
and the two are compared field by field — six fields for the card key, seven for the payment key. The
**Zeta** record is what the page shows. A disagreement throws instead of displaying either. There is
**no** silent fallback to Rust-only.

The suffix scan (the recovery listing) works the same way one level up: the invoice **template** is
composed in the page, `mz_ecdh_range` substitutes the row index, and each row's index, invoice, nonce
address, public key and address must equal Rust's. The invoice comparison is deliberate — the wording
(BRC-29 versus `prefix/suffix`) lives on the JS side, so the cross-check covers the composer as well
as the arithmetic.

Guarantees behind it, run in CI on both modules:

- `npm run test:zeta` — 17 corpus cases, every field across Rust, Zeta and a frozen oracle;
- `npm run check:zeta-wasm` — the built module reproduces every recorded seed;
- `npm run derive:zeta` — the built module derives every recorded public key **and the whole key
  record** (xprv, xpub, address, depth, fingerprint) at its path;
- `npm run ecdh:zeta` — the built module derives every recorded payment key (shared secret, tweak,
  payment address, counterparty address) **and every row of the five recorded suffix scans**;
- `npm run indices:zeta -- --wasm` — word indices and checksum come out right through the module;
- `node core-zeta/compare/freeze-scan.mjs --check` — the frozen scan rows still match `core-rust`.

**Known limitation, measured:** Zeta's scalar multiplication branches on secret digits. With a
quiet-machine protocol (warm-up, minimum of 5 rounds, minimum over 3 runs) `npm run timing:zeta` shows
a reproducible 8–21% spread — ≈19% on the GLV path, ≈8% on the shared secret and on a complete BRC-42
scan row. An earlier, contended measurement reported ≈5×/≈17×; that was machine noise, see
`core-zeta/README.md` ("Correction"). 8–21% is a leak worth fixing — which is why the switch stays off
in releases until blinding or a constant-time ladder brings it down to the harness floor (< 12%) and
keeps it there in a second run. The comparison above protects the _result_, not the _timing_.

## Design rules this code follows

1. **One implementation per operation.** No TS twin of a Rust function; the UI only calls commands.
   The single deliberate exception is the Zeta module: it mirrors seed and child-key derivation on
   purpose, and the app compares both results instead of trusting either (`deriveThroughSeed`).
2. **No silent degradation.** A failing CSPRNG, an unsupported word count, a wrong checksum, a bad
   path or weak user entropy all produce a message — never a plausible-looking result.
3. **Validate before deriving.** A phrase that fails the checksum never reaches BIP-32.
4. **No convenience that weakens the result.** "Use only my entropy" is the only way to leave the
   CSPRNG out, and it refuses anything below 128 bit.
5. **The export format is explicit.** `Watch-only` writes an xpub and no secret; a test asserts the
   file contains no `xprv`, no `tprv` and no mnemonic word.
6. **The web layer has no privileges.** No `fs`, no `http`, no `shell` permission in the Tauri
   capability file; the save dialog is invoked from Rust and the file is written by Rust.
7. **A secret does not stay where we put it.** Every Zeta call wipes its own arena before returning,
   and a copied secret leaves the clipboard again after 60 seconds (see "Out of scope" for where that
   stops working). What _is_ persisted is two booleans and nothing else: the capture switch
   (`capture.json`, Rust side) and whether the eye reveals secrets (`localStorage` key `kg:revealed`,
   written only when the eye is pressed). No phrase, key or path goes into either.
