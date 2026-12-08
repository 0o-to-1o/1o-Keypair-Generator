# Contributing to 1o Keypair Generator

Thanks for looking at this. It is a small, deliberately boring codebase: two implementations of the
same derivation — a Rust crate and a Zeta module — that must agree, a Tauri shell that wraps the
core, and an Aurelia page that renders what they return. Bugs here are security bugs, so the bar for
changes to derivation, entropy or export is higher than usual — but documentation, tests,
translations and UI work are welcome and cheap to review.

## Ground rules

1. **One implementation per operation.** Every cryptographic operation lives in `core-rust/`, and the
   frontend never re-implements it in TypeScript — it calls a Tauri command (desktop) or the Rust
   WebAssembly build (browser). A "quick TS twin" is a second source of truth and will be rejected.
   The one exception is `core-zeta/`: it mirrors seed and child-key derivation **on purpose**, so the
   app can compare two independent implementations. A change there is only acceptable together with
   the corpus checks below, because the comparison is the safety net.
2. **Validate before deriving.** A phrase that fails the BIP-39 checksum, an unsupported word count,
   a malformed path or a missing key never reaches the key code.
3. **No silent degradation.** When something cannot be computed, say so. A plausible-looking wrong
   address is worse than an error message.
4. **Crypto changes ship with vectors.** A change to BIP-39, BIP-32 or BRC-42 needs a test vector
   (known input → known output) taken from the specification or an independent implementation —
   `cargo test -p keypair-generator-core` must prove the new value, not merely not crash.
5. **Comments and docs are English.** User-facing strings are not: every visible text goes through
   the i18n files and exists in all five locales (`en`, `de`, `fr`, `es`, `american_revolutioneers`).
6. **Never paste a real seed phrase, xprv, WIF or backup file** into an issue, a PR, a screenshot or
   a test. Use published test vectors. Security reports go through [SECURITY.md](SECURITY.md), not
   the issue tracker.

## Set up

Requirements:

- **Node.js 26.12.1 or newer** (see `.nvmrc` and `engines` — the floor is a security release)
- **Rust** stable (`rustup default stable`), plus the platform libraries Tauri needs
  ([prerequisites](https://tauri.app/start/prerequisites/)) if you want the desktop shell
- **For the Zeta backend only:** LLVM 21 (`llc`, `wasm-ld`), a C compiler, `libzstd`/`zlib` — and on
  Windows a WSL distribution (`archlinux` by default, override with `WSL_DISTRO` / `--wsl-distro`).
  The pinned compiler is in `core-zeta/toolchain/`, so no Zeta install is needed.
- `npm install` — there is no `package-lock.json` in the repo on purpose, so do not commit one

```bash
npm install
npm run keypair:web:dev:rust   # the page in the browser, Rust backend
npm run keypair:module:zeta    # once: the Zeta module (long — see below)
npm run keypair:web:dev:zeta   # the same page on the Zeta backend
npm run keypair:desktop:dev:zeta
```

`keypair:web:dev:zeta` builds nothing by itself: without `public/zeta/keypair_generator.wasm` it stops
with the command that makes it. The Zeta path also asks Rust for `derive_from_seed`, so a stale Rust
artefact turns the switch into "unknown operation" — `npm run keypair:web:build:zeta` and the desktop
builds always build the Rust wasm first. Expect the first Zeta build to take a long time — `zetac`
needs about 90 minutes in WSL on this 40 k-line unit.

## Before you open a pull request

Run the checks that touch what you changed — all of them, if you touched the core:

| Command                                | What it proves                                                |
| -------------------------------------- | ------------------------------------------------------------- |
| `npm run check:types`                  | the frontend type-checks (`tsc --noEmit`)                     |
| `npm run check:wordlist`               | all bundled BIP-39 lists are UTF-8, NFKD, 2048 unique entries |
| `npm run check:wasm`                   | WASM and native Rust core produce the same values             |
| `cargo test -p keypair-generator-core` | BIP-39 / BIP-32 / BRC-42 vectors still hold                   |
| `cargo fmt --all -- --check`           | Rust formatting                                               |
| `npm run format:check`                 | Rust **and** Prettier formatting in one go                    |
| `npm run build`                        | the page still builds                                         |

If you changed the cryptography, also run the Zeta side — it is an independent implementation of the
same derivation and must keep agreeing (see [`core-zeta/README.md`](core-zeta/README.md) and the open
items in [`core-zeta/TODO.md`](core-zeta/TODO.md)):

| Command                                          | What it proves                                                                     |
| ------------------------------------------------ | ---------------------------------------------------------------------------------- |
| `npm run test:zeta`                              | 17 corpus cases across Rust, Zeta and a frozen oracle (272 field comparisons)      |
| `npm run zeta:wasm`                              | the module still compiles and links (slow: ~90 min)                                |
| `npm run check:zeta-wasm`                        | the built module reproduces every recorded seed                                    |
| `npm run derive:zeta`                            | the built module derives every recorded public key at its path                     |
| `npm run ecdh:zeta`                              | every recorded payment key **and** every row of the five suffix scans              |
| `node core-zeta/compare/freeze-scan.mjs --check` | the frozen scan rows still match `core-rust`                                       |
| `npm run indices:zeta -- --wasm`                 | word indices and checksum come out right through the module                        |
| `npm run timing:zeta`                            | the scalar-multiplication timings — they must stay flat if you claim constant time |

The same checks run in CI for every push to `main` and every pull request
([`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`ci-zeta.yml`](.github/workflows/ci-zeta.yml)).

## Where things live

```
core-rust/    the cryptography — no Tauri, no I/O, no state; review this first
core-zeta/    the second implementation (Zeta): vendor/, src/entry.z (host ABI), compare/, NOTICE.md
src-tauri/    Tauri v2 shell for desktop and Android (commands, screen-capture guard)
src/          Aurelia 2 interface — no crypto, it calls the API and renders
scripts/      public build, signing and release helpers
tests/        public validation scripts used by CI
dev-tools/    private maintainer tools; excluded from the public export
src/**/translations/<locale>.json  labels owned by that page or component
src/i18n/locales.ts  supported locales, selection and formatting
src/i18n/resources.ts  discovers and merges module dictionaries for Aurelia I18n
docs/         reviewer guide
```

## Adding an operation

The order matters, because each step is where the previous one is verified:

1. Implement it in `core-rust/src/` with a test vector.
2. Expose it as a command in `src-tauri/src/commands.rs`.
3. Call it from `src/services/keypair-api.ts` — never compute it in the page.
4. Add visible text to all five locale files beside its owner, not in the template.
5. Run the checks above; if the value is shown to the user, screenshot it in the PR (with a test
   phrase, never a real one).

If the operation should also exist on the Zeta backend, the order is inverted and stricter — the ABI
is a contract, so it changes last:

1. Add the function to `core-zeta/src/entry.z` with an explicit status code for every way it can
   refuse (no zero result that looks like an answer), and export it in `core-zeta/build.sh`.
2. Add a corpus case to `core-zeta/compare/chain-cases.json` (or a new check script beside
   `derive.mjs`) that pins the expected value from Rust **and** the oracle.
3. Extend `scripts/check-zeta-wasm.mjs` / `core-zeta/compare/*.mjs` so the check runs against the
   **built** module, not the sources.
4. Wire it in `src/services/zeta-backend.ts` (BigInt ABI, buffers overwritten in a `finally`) and
   compare it in `keypair-api.ts` — never trust the Zeta value on its own.
5. Rebuild (`npm run zeta:wasm`, ~90 min) and run every Zeta check above. A module that compiles is
   not a module that agrees.

## Commits and pull requests

- One topic per commit; the message says **why**, not just what. Present tense, English.
- Do not mix a rename or a reformat with a behaviour change.
- Keep the diff reviewable: if a change touches `core-rust/`, say in the PR description which
  vector you added and what it pins down.
- Generate nothing by hand that a script generates (`icons`, `wasm/`, `dist*`, `public/downloads/`).
  Icon assets are regenerated with `node dev-tools/icons.mjs` in the maintainer checkout.

## License

By contributing you agree that your contribution is licensed under the [MIT licence](LICENSE) that
covers this repository.
