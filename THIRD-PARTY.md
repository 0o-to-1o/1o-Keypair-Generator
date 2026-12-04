# Third-party assets

The app is MIT (see [LICENSE](LICENSE)). The following assets are not original work and keep their
own licences.

| Asset                                                                                                                                                                                   | Where                                         | Licence                                                                                         |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| **Raleway** (regular cut, `.woff` + `.woff2`)                                                                                                                                           | [`src/styles/fonts/`](src/styles/fonts)       | SIL Open Font License 1.1 — © The Raleway Project Authors                                       |
| **Geist** (variable `.woff2`, development font preview)                                                                                                                                 | [`src/styles/fonts/`](src/styles/fonts)       | SIL Open Font License 1.1 — © The Geist Project Authors                                         |
| **Lucide** icons (via the `lucide` package; the eight icons this app uses are listed in [`src/components/themed-icons/lucide/lucide.ts`](src/components/themed-icons/lucide/lucide.ts)) | bundled from `node_modules`                   | ISC — © Lucide Contributors                                                                     |
| **Brand marks** `Double-Struck_O.svg`, `Double-Struck_X.svg`, `Double-Stuck_1.gimp.svg`                                                                                                 | [`public/svg/brands/`](public/svg/brands)     | © the 0o project (first-party artwork, copied from `0o-frontend/public/svg/brands`)             |
| **`Double-Struck_B.svg`** (the app mark, 𝔹)                                                                                                                                             | [`public/svg/brands/`](public/svg/brands)     | glyph `u1D539` of Cambria Math (© Microsoft), normalised onto the Lucide design grid            |
| **Flags** `uk.svg`, `germany.svg`, `france.svg`, `spain.svg`, `betsy_ross_new.svg`                                                                                                      | [`public/svg/flags/`](public/svg/flags)       | public domain / first-party artwork (see the note in each file where present)                   |
| **Theme tokens, `colours.scss`, `_breakpoints.scss`, `_brand-icons.scss`**                                                                                                              | [`src/styles/`](src/styles)                   | MIT — ported from `0o-frontend`, trimmed (see the header comment of each file for what changed) |
| **Zeta crypto and BIP-39 sources**                                                                                                                                                      | [`core-zeta/vendor/`](core-zeta/vendor)       | MIT — vendored source snapshot; see [`core-zeta/NOTICE.md`](core-zeta/NOTICE.md)                |
| **`zetac` v1.0.23 Linux x86_64 compiler**                                                                                                                                               | [`core-zeta/toolchain/`](core-zeta/toolchain) | MIT — copyright and terms in [`ZETAC-LICENSE`](core-zeta/toolchain/ZETAC-LICENSE)               |

The Raleway licence text is available at <https://openfontlicense.org>; the Geist licence is included
as [`Geist-OFL.txt`](src/styles/fonts/Geist-OFL.txt). Both fonts are shipped unmodified. Geist is a
development-only preview and is not part of release builds.

## Rust crates (runtime)

Every runtime dependency is permissive. The complete list, taken from `cargo tree -e normal`:

| Crate                                                                                                                                                                                                                                    | Licence                                                                        |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `secp256k1`, `secp256k1-sys` (bitcoin-core/secp256k1, bundled C)                                                                                                                                                                         | **CC0-1.0**                                                                    |
| `bsv58`                                                                                                                                                                                                                                  | **Open BSV License v5** (see its `LICENSE`; no copyleft, attribution required) |
| `sha2`, `ripemd`, `hmac`, `pbkdf2`, `digest`, `block-buffer`, `crypto-common`, `cpufeatures`, `hmac`, `getrandom`, `rand*`, `hex`, `serde`/`serde_json`, `thiserror`, `typenum`, `proc-macro2`, `quote`, `syn`, `zerocopy`, `ppv-lite86` | MIT OR Apache-2.0                                                              |
| `subtle`                                                                                                                                                                                                                                 | BSD-3-Clause                                                                   |
| `generic-array`, `zmij`                                                                                                                                                                                                                  | MIT                                                                            |
| `memchr`                                                                                                                                                                                                                                 | Unlicense OR MIT                                                               |
| `tinyvec`                                                                                                                                                                                                                                | Zlib OR Apache-2.0 OR MIT                                                      |
| `unicode-normalization`, `unicode-ident`                                                                                                                                                                                                 | (MIT OR Apache-2.0) AND Unicode-3.0                                            |
| `wasm-bindgen` (browser build only)                                                                                                                                                                                                      | MIT OR Apache-2.0                                                              |

No GPL/AGPL/LGPL component is linked. The `secp256k1` C library is released under CC0 (public
domain dedication, no conditions). `bsv58` ships under the **Open BSV License v5** — read that
file if you plan to reuse this crate outside a BSV project; it is not one of the usual
OSI-permissive licences.
