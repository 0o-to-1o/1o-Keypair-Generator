# 1o Keypair Generator

Offline BIP-39 and BIP-32 key generation for Bitcoin SV. Available as a browser app, Tauri desktop
app, and Android app.

This is not a wallet. It never signs or broadcasts transactions and sends no telemetry. It makes no
automatic network requests; paymail lookup requires explicit user action. Private keys stay on
your device unless you explicitly export them.

## Features

- Generate and validate BIP-39 seed phrases.
- Choose from all 10 official BIP-39 wordlists; English remains the default and is the most widely supported.
- Import custom wordlists; compatible 2,048-word lists receive checksum verification, while other lists are clearly unverified.
- Derive BIP-32 keys and addresses for mainnet or testnet.
- Create BRC-42 payment keys and scan derivation ranges.
- Export and import `0o.card-backup` files.

## Download

Source-built releases are published on
[GitHub Releases](https://github.com/0o-to-1o/1o-Keypair-Generator/releases).

## Build

Requires Node.js 26.12.1+ and Rust 1.92+.

```sh
npm install
npm run build:web
npm run desktop:dev
npm run desktop:portable
npm run desktop:installer
npm run android:build
```

For Android, run `npm run android:init` once and install the Android SDK, NDK, and Java. Linux
desktop builds also need the Tauri system dependencies.

Desktop binaries for the test channel are built by CI, not by hand: a push to `test` runs
`.github/workflows/build-test.yml` and publishes Windows x64 and Linux x64 — portable and installer
— as the pre-release `test-v<version>`. The version comes from `package.json`; bump it before
publishing. `.github/workflows/ci.shell.yml` separately compiles the Linux Tauri shell only when
that version changes. Linux arm64 is opt-in (repository variable `KEYGEN_ARM64=true`) because
GitHub-hosted arm64 runners are not free for private repositories.
Android stays local: the APKs need the release keystore.

### Signing the Windows binaries

Two routes, both in `build-test.yml`, and neither invents a signature it cannot prove — the publisher
runs `signtool verify /pa` before it writes `signed: true` into the manifest:

| Route                                                                | What it needs                                                                                                                                                                                        | Does it remove "Unknown publisher"?                                                                          |
| -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `SIGNING_MODE=trusted` (**recommended**)                             | repository variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_TS_ENDPOINT`, `AZURE_TS_ACCOUNT`, `AZURE_TS_PROFILE`; a federated credential in Azure for this repository | **Yes** — the certificate is issued to the verified identity of Azure Trusted Signing                        |
| `SIGNING_CERT` + `SIGNING_CERT_PASSWORD` (secrets, `.pfx` as Base64) | a certificate file                                                                                                                                                                                   | only with a **public CA** (OV/EV); a self-signed one leaves the dialog, it only proves "these are our bytes" |

Trusted Signing needs no stored secret: the job asks GitHub for an OIDC token (`id-token: write`) and
Azure exchanges it for a short-lived credential. A certificate file, by contrast, is a long-lived
secret on the runner. Without either route the build is unsigned and the manifest says `signed: false`.

`npm run keypair:test` switches to the local `test` branch and starts the web app. The other channel
scripts require their corresponding local branches (`stable` and `prod` use `main`). The working
tree must be clean, and the branch must already exist.

## Public source check

`npm run clean:prod` checks the production-ready source without changing the working tree. In a
maintainer checkout it verifies a temporary public export; in the public checkout it checks npm
script paths. Run `npm run hooks:install` once to enable the pre-commit check on `test` and `main`.

## Test

```sh
npm test
npm run check:wordlist
npm run check:wasm
npm run check:types
```

`core-rust/` contains the production Rust implementation. `core-zeta/` contains vendored Zeta
sources for parity tests; it is not a product backend, with one deliberate exception: `npm run
keypair:zeta` starts the app on a dev switch that lets Zeta hash the BIP-39 seed while Rust derives
the keys, comparing both before anything is shown (`npm run zeta:wasm` builds that module,
`npm run check:zeta-wasm` tests it in Node). Released builds never set the switch. Running
`npm run test:zeta` requires Linux x86_64 (or WSL on Windows), LLVM 21, and a C compiler. The
required Zeta sources and compiler are included in the repository; the native parity test also needs
zstd/zlib development libraries. See [`core-zeta/README.md`](core-zeta/README.md).

## Project layout

- `core-rust/` — cryptography and key derivation.
- `core-zeta/` — vendored Zeta parity sources, plus the optional seed module behind
  `npm run keypair:zeta`; not part of a release build.
- `wasm/` — WebAssembly interface to the Rust core.
- `src-tauri/` — Tauri desktop and Android shell.
- `src/` — Aurelia frontend.

See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute and [SECURITY.md](SECURITY.md) to report a
security issue. Never share real seed phrases, private keys, or backup files.

## License

MIT. See [LICENSE](LICENSE).
