# Zeta parity and the Zeta seed backend

`core-rust/` is the production implementation. `core-zeta/` vendors the Zeta cryptography and
derivation code; the native parity test pins it against Rust and an independent oracle, and one
step of it — **BIP-39 mnemonic → seed** — is now callable from the app as a dev backend
(`npm run keypair:web:dev:zeta`, module in `public/zeta/`). Everything else in the app stays on Rust.

**Security gate — and what it actually covers.** The parity suite proves _output_ correctness only; it
says nothing about timing. Measured against the vendored code:

- **Data-independent, safe for secrets:** SHA-512, `hmac512_*`, `pbkdf2_sha512_64` — fixed round
  counts, loop lengths depend on input _length_ only. That is the whole of BIP-39 mnemonic → seed,
  the one feature built so far (`bip39_seed_bytes`), which is why that path is usable.
- **Variable-time, not safe on secret scalars:** `pj_mul`, `pj_mul_g` and `pt_mul_g_tbl` branch on
  the secret's digits/bits, and `pj_add` branches on zero. They run **on the private key**: in
  BIP-32 `CKDpriv` (to compute the parent public key and its fingerprint), in address derivation
  and in BRC-42 ECDH. A key generator's output _is_ that key, so this is its critical path.
- **Variable-time and worse, signing only:** `n_inv_fast` inverts the ECDSA nonce with
  data-dependent loops. The generator never signs, so this is not on the app's path today — it
  blocks any future transaction signing, where one bad nonce loses the key.

`scalar_add_mod_n` is fixed-shape (8 limbs, no early exit) and acceptable.

In practice the exposure needs an observer that can time individual 256-bit scalar multiplications
(co-resident process, shared cache, or a fine-grained timer next to the WASM instance). That is
close to the "compromised OS" this project already declares out of scope — but it is _not_ covered
if Zeta-WASM ever runs in a page next to third-party script. Until the scalar code is replaced by a
constant-time ladder **and** that is shown by measurement, keep Zeta off every secret-scalar path.

That measurement exists: `npm run timing:zeta` builds `src/timing.z` and times six paths over 24
different scalars (`compare/timing.mjs`). Numbers from 2026-12-07, method: warm-up pass, minimum of 5
rounds per case, then minimum per case over 3 runs of the binary — noise only ever adds time, so the
minimum is the closest this harness gets to the algorithm alone.

| path                                | fastest  | slowest  | spread |
| ----------------------------------- | -------- | -------- | ------ |
| `pt_mul_g_tbl` (BIP-32)             | ≈0.82 ms | ≈0.91 ms | 11.9%  |
| `pj_mul_g` (double-and-add)         | ≈2.62 ms | ≈2.92 ms | 11.4%  |
| `pj_mul(k, G)` (GLV, ECDH)          | ≈1.88 ms | ≈2.25 ms | 19.2%  |
| `ecdh_point` (shared secret)        | ≈2.12 ms | ≈2.29 ms | 7.8%   |
| `brc42_derive_pub` (one scan row)   | ≈3.14 ms | ≈3.42 ms | 8.9%   |
| `brc42_derive_priv` (spending side) | ≈1.92 ms | ≈2.34 ms | 21.5%  |

**Correction.** An earlier run of this harness reported ≈5× and ≈17×. Those numbers came from a
machine that was building the 40 k-line module at the same time; repeating the measurement on a quiet
machine, with the protocol above, gives the 8–21% above. The dependency on the scalar is **real** (the
same cases are the slow ones in every run, at different indices than the noise spikes) — but it is one
to two orders of magnitude smaller than first published. The old figures are quoted nowhere else.

The clusters are still the point: 19–21% on GLV and on the spending side, ~8% on the shared secret and
a scan row. Per payment key that is ~0.1 ms of signal on ~3 ms of work. The ladder — or blinding —
has to bring those rows to the floor set by `pt_mul_g_tbl` (< 12%) and keep them there in a second run;
if it cannot beat the harness's own noise, the harness has to get better first.

The required Zeta modules are vendored under `vendor/`. The pinned Linux x86_64 compiler and its
license are in `toolchain/`; no other checkout is required. See [NOTICE.md](NOTICE.md) for source
and compiler details.

## Parity test

Run from the repository root:

```sh
npm run test:zeta
```

This builds the native Zeta comparator, then checks the 17 frozen cases against both `core-rust`
and the independent oracle. On Windows, the build and comparator run in WSL; set `WSL_DISTRO` if
the distribution is not named `archlinux`. `ZETA_BUILD_DIR` can select a Linux-side build folder.

To reuse the existing comparator binary:

```sh
npm run test:zeta:nobuild
```

For how the Zeta code treats passphrases — the old 16-byte packed representation, the removed salt
limit, and the NFKD contract — see [BIP39-PASSPHRASE.md](BIP39-PASSPHRASE.md).

The native test requires a C compiler, LLVM 21 `llc`, and the system zstd/zlib development
libraries. Rust and Node.js are required by the repository's normal test commands.

## The WASM seed module

`npm run zeta:wasm` builds `public/zeta/keypair_generator.wasm` (via `core-zeta/build.sh`, in WSL on
Windows). `npm run check:zeta-wasm` then instantiates it in Node and requires every corpus case to
reproduce its frozen `seedHex` — that is the check that the built artefact, not just the sources, is
correct.

The ABI is deliberately small, because a raw module has no bindings layer
([`src/abi.z`](src/abi.z)):

```text
runtime_malloc(size) -> ptr          zeta_arena_reset()          memory
mz_bip39_seed(phrase_ptr, phrase_len, pass_ptr, pass_len, out64) -> status
mz_derive_pubkey(seed_hex_ptr, seed_hex_len, path_ptr, path_len, out33) -> status
mz_ecdh(seed_hex_ptr, seed_hex_len, path_ptr, path_len, cp_ptr, inv_ptr, inv_len, net, out, cap) -> status
mz_ecdh_range(seed_hex_ptr, seed_hex_len, path_ptr, path_len, cp_ptr,
              tpl_ptr, tpl_len, nonce_ptr, nonce_len, first, count, net, out, cap) -> status
mz_derive_key(seed_hex_ptr, seed_hex_len, path_ptr, path_len, net, out, out_cap) -> status
mz_bip39_entropy_to_indices(entropy_ptr, entropy_len, out) -> status
mz_bip39_check_indices(index_ptr, word_count) -> status
```

`mz_derive_key` writes the whole record as `key=value` text — `xprv`, `xpub`, `address`,
`publickey`, `depth`, `fparent`, `fpmaster` — because those parts are text anyway. `net` is `0`
(mainnet) or `1` (testnet): version bytes and address prefix come from the caller, never from a
guess.

The host allocates, writes UTF-8, calls, reads the result back, and overwrites both buffers; the
module resets its bump allocator per call, and `runtime_free` overwrites. Status `0` is success, `1`
an empty phrase, `2` an out-of-range argument, `3` a checksum mismatch, `4` a path segment that is
not a number, `5` a derivation that failed (invalid child), `6` a seed that is not whole hex, `7` a
buffer that is too small, `8` a counterparty key that is not a compressed point, `9` an invoice
template without `{i}`, `10` a scan range outside the non-hardened indices.

`mz_ecdh_range` is the recovery listing (`deriveEcdhRange`): it takes the invoice as a **template**
with `{i}` for the row index — the wording is policy and stays in the host, but 2 000 finished
invoices would be 2 000 buffers for one loop. The identity key and the shared point are computed
once, so a row is one HMAC, one scalar addition and one multiply. It writes
`index|nonceAddress|publicKey|address` per line; the nonce address is `<noncePath>/2/<index>` for every
row, and the host decides whether to show it.

Carrying the curve costs space: the module is ~1.7 MB (the seed-only build was 113 kB) and reserves
`--initial-memory=67108864` (64 MiB — the mobile budget, see `TODO.md` P4). It also needs a bigger
**stack** than `wasm-ld`'s 64 KiB default — see `-z stack-size=8388608` in [`build.sh`](build.sh);
with the default, the first derivation fails with `memory access out of bounds` (and takes every
later call with it), which looks like a bad pointer rather than a full stack.

**The derivation itself runs in Zeta.** `mz_derive_pubkey` parses the text path, walks it with
`root_from_seed`/`ckdpriv_child` and multiplies with `pt_mul_g_tbl`; no Rust is involved in the key
it returns. Two checks stand behind it:

- `npm run test:zeta` compares the Zeta chain against `core-rust` and the frozen oracle on 17 cases;
- `npm run derive:zeta` runs the **built module** over every corpus seed and requires the exact
  `publicKey` per path — so a stale module or a renamed export fails here, not in the browser.

The security gate below still holds: the scalar code branches on secret digits. That is why the app
compares the Zeta point with the Rust one on every derivation and refuses to show a key when they
differ — the cross-check is what makes the variable-time path acceptable for now.

### Trying it from the app

```sh
npm run keypair:module:zeta    # builds public/zeta/keypair_generator.wasm (long)
npm run keypair:web:dev:zeta   # `vite` with the switch on, current branch
npm run keypair:test:zeta      # the same on the test branch (clean tree required)
```

With `VITE_KEYPAIR_BACKEND=zeta` the seed, the key record (`xprv`, `xpub`, address, depth,
fingerprint) and the single BRC-42 payment key come from Zeta, and every field is **compared** against
the same derivation on Rust before a key is shown — a disagreement throws instead of displaying
either. What the page shows is the Zeta record. The generator page says the switch is on
(`backend.zeta`). The **suffix scan** and the backup file stay on Rust: the scan would need its own
export for `count` rows, the backup is a file format that other wallets read. The full list of what a
100 % Zeta build would still need, and why, is in
[NOTICE.md](NOTICE.md#status-what-is-still-missing-for-a-100--zeta-build).

`npm run keypair:<channel>:rust` stays on Rust, unchanged.

## Builds in CI

The `zeta` workflow ([`.github/workflows/ci-zeta.yml`](../.github/workflows/ci-zeta.yml)) builds **both**
modules from the same corpus and offers them as one artifact, so the two backends can be compared
instead of taken on trust:

| Artifact                      | Built from                       | Toolchain                          |
| ----------------------------- | -------------------------------- | ---------------------------------- |
| `keypair_generator-rust.wasm` | `wasm/src/lib.rs` → `core-rust/` | `cargo` + `wasm-bindgen`           |
| `keypair_generator-zeta.wasm` | `src/entry.z` + `vendor/`        | pinned `zetac` + `llc` + `wasm-ld` |

It also runs the native parity comparison, then executes the built Zeta module against every
recorded seed (`npm run check:zeta-wasm`) and every recorded public key (`npm run derive:zeta`)
before uploading. A `workflow_dispatch` with `release_tag` attaches
both files plus `SHA256SUMS.txt` to an existing release, so nobody needs a GitHub account to fetch
them.

`zorb.toml` is package metadata. The current compiler does not resolve its `[dependencies]`;
the build scripts concatenate the local vendored modules instead.

## Verdict: is the app "100 % Zeta"?

No — and the wording matters, because four different things get called that:

| Claim                                                   | True today?                                                                      |
| ------------------------------------------------------- | -------------------------------------------------------------------------------- |
| The key the page shows is derived by Zeta               | **Yes.** Seed, path walk, curve point, `xprv`/`xpub`/address, depth, fingerprint |
| The payment key (ECDH) is derived by Zeta               | **Yes for one derivation.** Seven fields compared per call; the scan is Rust     |
| The card formats (BIP-39 evidence) are produced by Zeta | **Yes.** Corpus-verified, and the host only writes the files                     |
| Nothing else computes a key                             | **No.** Rust derives the same key as a comparison, on purpose                    |
| Every secret-scalar operation runs on Zeta              | **No.** The suffix scan (up to 2 000 rows) is Rust-only                          |
| Zeta's scalar code is safe for a shipping build         | **Not proven.** Used paths measure 5–11%; the ladder is in, the scan is not      |

So: the _card key_ **and** the single payment key are 100 % Zeta, the _suffix scan_ is not, and the
scalar work (TODO P1) brought the used paths from 19–21% to 5–11% — measured, twice, with the same
slow cases. Calling the app "100 % Zeta" while the scan is unported would still be the one claim this
repository must not make.

The open work, with acceptance tests and the traps that cost the most time, is in
[TODO.md](TODO.md).
