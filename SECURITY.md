# Security policy

This is a **key generator**: whoever reads the phrase reads the money. Treat every bug report
about derivation, entropy or export as security-relevant.

## Supported versions

`0.5.x` — the current release line. There are no older lines yet: every earlier build was a test
channel artefact of the same project.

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
| Weak entropy → guessable seed (the Coldcard 2021 failure) | The default source is the OS CSPRNG (`getrandom`). User entropy is _mixed_ by hashing and XOR, never replacing the CSPRNG unless the user explicitly asks — and then ≥ 128 bit is enforced. A failing entropy source aborts the request; there is no silent fallback.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | [`core-rust/src/entropy.rs`](core-rust/src/entropy.rs)                                                                        |     | Two implementations of the same derivation | BIP-39 **and** BIP-32 are each implemented once (`core-rust/src/bip39.rs`, `core-rust/src/bip32.rs`); the browser build runs the same code as WebAssembly, and `npm run check:wasm` pins the vectors against that artefact. The UI derives nothing. | `core-rust/` |
| A mistyped phrase silently producing a different wallet   | The checksum is verified before anything is derived, and the failing word is named.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `bip39::mnemonic_to_entropy`                                                                                                  |
| A non-standard xprv that other wallets reject             | Official BIP-32 vector 1 is pinned for master **and** `m/0'`, including the parent fingerprint.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `derive::tests`                                                                                                               |
| Data leaving the machine                                  | No network stack is used, no telemetry, no update check. The web layer holds no filesystem, network or shell permission; the only write path for user data is the save dialog opened from Rust — the one thing the shell keeps on its own is the screen-recording switch (`capture.json`, one boolean, no phrase material). The two brand links are the single outbound path: an explicit click hands a **name** (`site` / `studio`) to Rust, which maps it to `https://0o-to-1o.pro/` or `bitcoin://` and lets the **operating system** open it — the app never navigates and never connects.                                                                                                                                                                                                                     | `src-tauri/capabilities/default.json`, `commands::save_backup`, `commands::open_brand_target`, `capture_pref`                 |
| A compromised dependency                                  | The dependency set is deliberately tiny (see `cargo tree`): `secp256k1`, `sha2`/`ripemd`/`hmac`/`pbkdf2`, `bsv58`, `getrandom`, `serde`. No networking crate, no async runtime, no wallet framework — the WebAssembly build would not compile with one.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `core-rust/Cargo.toml`                                                                                                        |
| The phrase ends up in a screen recording or screenshot    | The window is excluded from capture: `contentProtected` **and** an explicit `set_content_protected(…)` at startup — Windows `WDA_EXCLUDEFROMCAPTURE` (invisible to every recorder/screenshot tool, 10 2004+), macOS `NSWindow.sharingType = .none`. Android has no Tauri equivalent and sets `FLAG_SECURE` on the activity. Protection is the default and the toolbar can switch it off for a demo; that choice is **stored** in `capture.json` next to the app data (one field, `allowCapture` — the same file 1o Studio writes), so it survives a restart. A missing or damaged file means protected (fail closed); a debug build can additionally start unprotected with `O0_ALLOW_CAPTURE=1` (desktop) or its debuggable APK (Android) so the app's own flows can be filmed. Linux/GTK has no API — see below. | `src-tauri/tauri.conf.json`, `src-tauri/src/lib.rs`, `src-tauri/src/capture_pref.rs`, `scripts/lib/android-capture-guard.mjs` |

### Out of scope (documented, not solved)

- **A compromised operating system.** Malware with process access can read the phrase from memory,
  hook the clipboard or capture the screen.
- **Memory zeroisation.** Rust `String`/`Vec` and JS strings are not wiped after use; the phrase
  stays in the heap until the process exits. Closing the window ends the process, which is the
  practical answer for a generator.
- **The clipboard.** "Copy phrase" leaves the phrase in the OS clipboard, where any app can read it
  and where some clipboard managers keep history. We do not clear it for you.
- **Screenshots and screen sharing on Linux.** GTK/WebKitGTK offers no counterpart to
  `WDA_EXCLUDEFROMCAPTURE`/`sharingType`, so the Linux build stays capturable. Use a desktop
  session without a capture service if that matters. On Windows, macOS and Android the window is
  excluded from screenshots, recordings and the task switcher preview — **a phone pointed at the
  screen is still a camera**, and that is out of scope by definition.
- **Physical access** to an unlocked machine.
- **Supply chain of the build machine** — the released binaries are built on ours. If that matters
  to you, build from source (see README) and compare the SHA-256.

## Design rules this code follows

1. **One implementation per operation.** No TS twin of a Rust function; the UI only calls commands.
2. **No silent degradation.** A failing CSPRNG, an unsupported word count, a wrong checksum, a bad
   path or weak user entropy all produce a message — never a plausible-looking result.
3. **Validate before deriving.** A phrase that fails the checksum never reaches BIP-32.
4. **No convenience that weakens the result.** "Use only my entropy" is the only way to leave the
   CSPRNG out, and it refuses anything below 128 bit.
5. **The export format is explicit.** `Watch-only` writes an xpub and no secret; a test asserts the
   file contains no `xprv`, no `tprv` and no mnemonic word.
6. **The web layer has no privileges.** No `fs`, no `http`, no `shell` permission in the Tauri
   capability file; the save dialog is invoked from Rust and the file is written by Rust.
