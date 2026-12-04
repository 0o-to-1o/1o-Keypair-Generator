# Contributing to 1o Keypair Generator

Thanks for looking at this. It is a small, deliberately boring codebase: one Rust crate does the
cryptography, a Tauri shell wraps it, and an Aurelia page renders what it returns. Bugs here are
security bugs, so the bar for changes to derivation, entropy or export is higher than usual — but
documentation, tests, translations and UI work are welcome and cheap to review.

## Ground rules

1. **One implementation per operation.** Every cryptographic operation lives in `core-rust/`. The
   frontend never re-implements it in TypeScript — it calls a Tauri command. A "quick TS twin" is a
   second source of truth and will be rejected.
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
- `npm install` — there is no `package-lock.json` in the repo on purpose, so do not commit one

```bash
npm install
npm run dev            # the page in the browser (Vite)
npm run desktop:dev    # the same page inside the Tauri shell
```

## Before you open a pull request

Run the checks that touch what you changed — all of them, if you touched the core:

| Command                                | What it proves                                                |
| -------------------------------------- | ------------------------------------------------------------- |
| `npm run check:types`                  | the frontend type-checks (`tsc --noEmit`)                     |
| `npm run check:wordlist`               | all bundled BIP-39 lists are UTF-8, NFKD, 2048 unique entries |
| `npm run check:wasm`                   | WASM and native core produce the same values                  |
| `cargo test -p keypair-generator-core` | BIP-39 / BIP-32 / BRC-42 vectors still hold                   |
| `cargo fmt --all -- --check`           | Rust formatting                                               |
| `npm run format:check`                 | Rust **and** Prettier formatting in one go                    |
| `npm run build`                        | the page still builds                                         |

The same checks run in CI for every push to `main` and every pull request
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

If you changed the cryptography, also run `npm run test:zeta` — it compares the Rust core against an
independent implementation on generated cases (see [`core-zeta/README.md`](core-zeta/README.md)).

## Where things live

```
core-rust/    the cryptography — no Tauri, no I/O, no state; review this first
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
