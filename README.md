# 1o Keypair Generator

Offline BIP-39 and BIP-32 key generation for Bitcoin SV, as a browser app, a Tauri desktop app and an
Android app.

Not a wallet: it never signs or broadcasts, sends no telemetry and makes no automatic network
requests. Private keys stay on your device unless you export them.

## Features

- Generate and validate BIP-39 seed phrases, all 10 official wordlists, custom lists.
- Derive BIP-32 keys and addresses, mainnet or testnet.
- Create BRC-42 payment keys and scan derivation ranges.
- Export and import `0o.card-backup` files — paste, open, or drop one onto the window.

## Download

[GitHub Releases](https://github.com/0o-to-1o/1o-Keypair-Generator/releases). Every target ships
**twice** — `...-rust` (the Rust core) and `...-zeta` (the same derivation in Zeta, `core-zeta/`) —
for Windows x64, Linux x64/arm64 and macOS arm64/x64. The portable build is one file: `…-portable-*.exe`
on Windows, `…-portable-*.bin` on Linux and macOS (a bare executable has no natural extension, and
without one the save dialog reads the version as the file type). On Linux/macOS make it executable
with `chmod +x` after downloading. The macOS `.dmg` is unsigned, so Gatekeeper
asks once on first start.

## Build

Node.js 26.12.1+, Rust 1.94+, and for the Zeta build LLVM 21 with `wasm-ld` (Linux x86_64, or WSL on
Windows).

```sh
npm install
npm run keypair:module:zeta        # the Zeta module -> public/zeta/ (needed by every :zeta build)
npm run keypair:web:dev:rust       # browser app on the dev server
npm run keypair:web:build:zeta     # browser bundle
npm run keypair:desktop:dev:zeta   # Tauri app on the dev server
npm run keypair:desktop:portable:rust
npm run keypair:desktop:installer:zeta
npm run keypair:android:build:rust
```

Every target has both backends: `npm run keypair:<web|desktop|android>:<dev|build|portable|installer>:<rust|zeta>`.
The backend is baked in at **build time** (`VITE_KEYPAIR_BACKEND`, set by `scripts/with-backend.mjs`
— `rust` also clears an inherited value), so a `-zeta` binary carries the Zeta module and a `-rust`
binary does not. `:zeta` stops immediately when `public/zeta/keypair_generator.wasm` is missing,
instead of building a binary that cannot derive.

Android needs `npm run android:init` once plus SDK, NDK and Java; Linux desktop needs the Tauri system
dependencies, macOS needs Xcode's command line tools. `npm run keypair:<dev|test|stable|prod>:<rust|zeta>`
switches to that branch and starts the web app there (clean tree required). CI builds the test channel
on a push to `test` and publishes `test-v<version>`; the version lives in `package.json`.

## Test

```sh
npm test                   # Rust core
npm run check:types
npm run check:wordlist
npm run check:wasm         # Rust wasm artefact against the vectors
npm run test:zeta          # Rust <-> Zeta <-> frozen oracle (needs LLVM 21)
npm run check:zeta-wasm    # the built Zeta module against the corpus
npm run derive:zeta        # every recorded public key and key record
npm run ecdh:zeta          # every recorded payment key and suffix scan
npm run timing:zeta        # scalar-multiplication timings
```

`core-zeta/` is a second, independent implementation of the same derivations — not a preview: its
module is what the `-zeta` builds ship, and every value is compared with the Rust one before it is
shown. [`core-zeta/README.md`](core-zeta/README.md) has the ABI and the measurements.

## Layout

- `core-rust/` — Rust core (cryptography, derivation, backup files).
- `core-zeta/` — Zeta implementation: vendored sources, ABI, parity corpus.
- `wasm/` — WebAssembly interface to the Rust core.
- `src-tauri/` — Tauri desktop and Android shell.
- `src/` — Aurelia frontend.

`npm run clean:prod` checks the public source; `npm run hooks:install` enables the pre-commit check.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Never share real seed phrases,
private keys or backup files.

## License

MIT. See [LICENSE](LICENSE).
