# Zeta parity sources

The Zeta crypto and BIP-39 modules in `vendor/` are included under the repository's MIT license.
They were copied from the ZetaSV source snapshot at commit
`399993c889febd8bb89f41d19e5641c5b242362a`.

The `toolchain/zetac-linux-x86_64` compiler is distributed under the MIT license; see
[`toolchain/ZETAC-LICENSE`](toolchain/ZETAC-LICENSE). Its SHA-256 is
`a30c028552c9dbc4b6ab1502ea4301f8ecb4b7549848ce14c2a1588ad76b103f`.

The native parity harness also includes the ZetaSV runtime support source from the same
snapshot. It is used only by the parity test binary and is not part of the application.

---

# Status: what is still missing for a 100 % Zeta build

Written 2026-12-06, after the derivation moved into Zeta. Everything below is about the **gap between
"Zeta computes the key" (reached) and "the app needs nothing but Zeta" (not reached)**. Each section
says what is missing, why it is missing, and what it would take — not whether it is worth it.

The actionable version of this file — priorities, acceptance tests, toolchain traps — is
[TODO.md](TODO.md).

## What Zeta does today

`src/entry.z` exposes five entry points that are linked into `public/zeta/keypair_generator.wasm`:

| Export                        | Work done inside the module                                                                    | Proof                                                                   |
| ----------------------------- | ---------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `mz_bip39_seed`               | PBKDF2-HMAC-SHA-512 over an arbitrarily long passphrase                                        | `npm run check:zeta-wasm` — 17/17 corpus seeds                          |
| `mz_derive_pubkey`            | text path → `root_from_seed` → `ckdpriv_child` per segment → `pt_mul_g_tbl` → 33-byte point    | `npm run derive:zeta`                                                   |
| `mz_derive_key`               | the same walk plus `xprv_serialize` / `b58_encode82` / `public_key_address` → the whole record | `npm run derive:zeta` — xprv, xpub, address, pubkey, depth, fingerprint |
| `mz_bip39_entropy_to_indices` | entropy → 11-bit indices (no wordlist involved)                                                | `npm run indices:zeta -- --wasm`                                        |
| `mz_bip39_check_indices`      | checksum over an index list                                                                    | same                                                                    |

So the seed, the curve point **and the key strings** of a card come from Zeta. What is left is the
parts that are not derivation: ECDH/BRC-42, the suffix scan, the mnemonic generation and the backup
files.

## The gaps, in the order that matters

### 1. The key record — **closed**

`mz_derive_key` writes the record as `key=value` text into the caller's buffer (`xprv`, `xpub`,
`address`, `publickey`, `depth`, `fparent`, `fpmaster`). It reuses the vendored pieces that were
already there — `xprv_serialize`, `xprv_with_checksum`, `b58_encode82`, `public_key_address`,
`hash160` — so nothing was re-implemented: the export is the glue that was missing, plus the
master-fingerprint read (`fa(public_key33_hash160(q))`) and the network version bytes
(`0x0488ADE4`/`0x0488B21E` mainnet, `0x04358394`/`0x043587CF` testnet) passed in, not baked in.

Proof: for the `k0` case (seed `c55257c3…`, path `m/0'/0/0`) the module produced the exact corpus
values — `xprv9zV41NrMMo3U4aJ1xrqBzamW4aWnVTv3A5tXuEpvvKp9oHBJLN7XheQuCRZjoi9FnnEKXqHNfozuwXAsvRU8pz9zq9i4fopLHxvcj7cmGot`,
`xpub6DUQQtPFCAbmH4NV4tNCMiiEccMGtvdtXJp8hdEYUfM8g5WSsuRnFSjP3jQqrdr8VcGB2AVc2LJ9hp2FRSgua65zVYiFCrXjnT4e4J5nzmf`,
address `1KSQwLw4ZdFVnopsAjEs3yG2zVtjuNTExM`, depth `3`, master fingerprint `b4e3f5ed` — and
`npm run derive:zeta` now compares all of them for every corpus case.

### 2. Address and xpub text — **closed together with item 1**

The module formats the Base58 strings itself into the caller's buffer, so the host holds no encoder:
`zeta-backend.ts` only parses `key=value` lines. Network version bytes and the address prefix travel
as the `net` argument (`0` mainnet, `1` testnet), so a testnet card cannot silently get a mainnet
string.

### 3. ECDH and the BRC-42 flows — **single derivation closed, scan open**

`mz_ecdh` derives the whole payment record on Zeta: `shared`, `tweak`, `ipk`, `iaddr`, `pubkey`,
`address`, `caddr`. Corpus check: `k0` (12 words, counter suffix) and `k4` (5-level path,
`subscription/42/[nonce]`) — **all seven fields identical** (`src/ecdh_check.z` natively,
`npm run ecdh:zeta` through the built module).

The invoice text is **passed in**, not composed: `2-<level>-<protocol>-<prefix> <suffix>` (BRC-29)
versus our `prefix/suffix` is policy, and the host already knows which one the user picked.

Still on Rust: **the suffix scan** (`deriveEcdhRange`, up to 2 000 rows). It reuses one seed and one
shared secret per scan, so each row is a HMAC, a scalar addition and one multiplication — the same
shape as the single derivation, but a separate export and a separate corpus case. Until then a scan
stays Rust-only.

The variable-time caveat from item 6 applied here through two secret-scalar multiplications per row.
With the constant-op ladder in place (P1) the multiplication is flat; the scan is not ported yet, so
the statement stands for the scan only.

### 4. Mnemonic generation and validation (`generate`, `validate`)

Deliberately **not** a Zeta gap, and it should stay that way:

- the **entropy** must come from a CSPRNG; the module has no randomness source and should not grow
  one (a WebAssembly module cannot see the OS entropy the browser gives the page);
- the **words** are mapping, not crypto. Zeta returns indices, the host maps them through whichever
  list it holds — that is exactly what makes a custom wordlist work without a rebuild. Moving the
  list into the module would break the feature.

So `generate`/`validate` stay split: CSPRNG + lists host-side, indices/checksum in Zeta. Calling that
"not 100 % Zeta" would be a category error.

### 5. The backup and vault files (JSON) — **decision: stays on Rust, and now we can say why**

`0o.card-backup` and `0o.vault` are **text**: `backup.rs` and `vault.rs` build them with
`serde_json` (the vault is a readable report: phrase → seed → path → public key → address with a
`read_me` block).

The tooling objection is gone: `@encoding/serde_json` 1.0.149 exists as a complete source tree
(`github.com/murphsicles/serde_json`, 41 files) and `number.zeta`, `ser.zeta`, `value/mod.zeta`
translate with our pinned `zetac` (`exit=0`). So a JSON writer inside the module is **possible**.

The decision is still "keep it on Rust", for reasons that surviving tooling does not change:

- the vault's whole purpose is that a human (or a model) can read it, and it is **read back by other
  wallets** — a converted port is new code on the one path where silent corruption costs a wallet;
- there is no functional gain: the file is built after the keys exist, on the host side, where the
  phrase already is;
- nothing about it is a derivation, so "100 % Zeta" does not become truer by moving it.

There is **no AEAD in `core-rust`** (checked: no `aes`/`gcm` dependency, and the card container
`o1:aes-gcm:…` lives in the app, not in this crate), so "the encryption" was never a gap here.

### 6. Constant-time scalar multiplication (the only _security_ gap)

Measured with `npm run timing:zeta` — 24 scalars, warm-up pass, minimum of 5 rounds per case, then
minimum per case over 3 runs of the binary (2026-12-07, quiet machine):

| Path                                     | Fastest  | Slowest  | Spread |
| ---------------------------------------- | -------- | -------- | ------ |
| `pt_mul_g_tbl` (used by `mz_derive_key`) | ≈0.82 ms | ≈0.91 ms | 11.9%  |
| `pj_mul_g` (double-and-add)              | ≈2.62 ms | ≈2.92 ms | 11.4%  |
| `pj_mul(k, G)` with GLV                  | ≈1.88 ms | ≈2.25 ms | 19.2%  |
| `ecdh_point` (shared secret)             | ≈2.12 ms | ≈2.29 ms | 7.8%   |
| `brc42_derive_pub` (one scan row)        | ≈3.14 ms | ≈3.42 ms | 8.9%   |
| `brc42_derive_priv` (spending side)      | ≈1.92 ms | ≈2.34 ms | 21.5%  |

**An earlier version of this file claimed ≈5× and ≈17×. That was wrong** — the machine was building
the module at the time. With the protocol above the leak is 8–21%, and it is real: the same cases are
the slow ones in every run, while the noise spikes land on different cases each time. The correction
matters for the decision, not just for the record: 8–21% is a leak worth fixing, it is not a reason to
declare the path unusable.

The values form clusters, not noise: the code branches on secret digits. An observer who can time the
page (a co-resident process, a shared machine, a remote timing attacker against a server-side build)
learns something about the private key. Consequences:

- the key that Zeta derives is **compared against Rust before it is shown** (`deriveThroughSeed`), so
  a wrong key cannot be displayed — but a _correct_ key still leaks its timing;
- this is why `VITE_KEYPAIR_BACKEND=zeta` is a development switch and released builds do not ship
  `public/zeta/`;
- the comparison cannot rescue ECDH the same way: it proves the _value_, never the _timing_.

#### Where exactly the branches are

Not one leak, four, and they sit in different layers — which is why "make it flat" is a rewrite of the
scalar layer, not a patch:

| Layer         | Site                                                                         | What leaks                                                                                        |
| ------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| window select | `pt_table.z:16762` `if d5 < 0 { … pt_neg(ptt_5(0 - d5)) … }`                 | **which precomputed point is read** (cache line) _and_ whether a negation runs — per window digit |
| ladder        | `point.z:197` `pj_mul_g`: `if bit == 1 { r = pj_add_mixed(r, g); }`          | one conditional add per secret bit                                                                |
| GLV recoding  | `point.z:363` `pj_mul`: `if d1 == 1 … if d1 == 15` (30 branches per window)  | the nibble value, 132 windows deep                                                                |
| addition      | `point.z:158/168/169` `pj_add_mixed`: `if fe_is_zero(z1) == 1 { return q; }` | early return on the point at infinity and on `h == 0`                                             |
| inversion     | `fe_inv.z:388` `while done == 0 { … if uo == 0 … }`                          | **iteration count** of binary extended Euclid — the strongest signal of the four                  |

The last one is the reason a simple "remove the `if`" pass is not enough: the inversion's loop runs a
data-dependent number of times, so even a branchless ladder above it leaks through `fe_inv`.

#### Blinding: tried, measured, **not sufficient on its own**

`core-zeta/src/blind.z` is the experiment: `k1` random, `k2 = (k − k1) mod n`, then
`k·P = k1·P + k2·P` — two multiplications whose scalars are individually uniform, so `pj_mul` never
sees a scalar correlated with the key. Built and run natively (self-tests: `n_sub_mod`,
`pj_mul(1,P) == P`, `pj_mul(2,P) == P+P`, split identity, both additions — all 6 green, every case
`same == 1`).

Three runs, per-case minimum over runs:

| path                        | spread (direct)      | spread (blinded)     | cost |
| --------------------------- | -------------------- | -------------------- | ---- |
| `pj_mul(k, P)` → two halves | 44.7 / 24.5 / 26.1 % | 16.8 / 18.6 / 18.2 % | 2.0× |

So blinding **removes about half the spread and lands at the harness floor** (`pt_mul_g_tbl` measures
11.9% on a quiet machine) — but it does not reach zero, and it cannot: `k1 + k2 = k` exactly, so the
two timings are anti-correlated and their sum still carries a residue of `k`. Any claim of "flat"
would be a claim about the harness, not the code.

**Consequence for the decision:** blinding alone does not justify shipping ECDH on Zeta. It does make
a _hybrid_ attractive — blinding for the correlation, plus the branch/table fixes only where the
measurement says they dominate — but neither is done, and the honest status stays "ECDH and the
suffix scan run on Rust".

The measurement also points at where a hybrid would have to start: `ecdh_point` (one `pj_mul`) is
**7.8%** while `pj_mul(k, G)` alone is **19.2%** and `brc42_derive_priv` is **21.5%**. Same
multiplication, three different spreads — the extra variance comes from the GLV recoding and from
`scalar_add_mod_n`, not from the ladder.

#### The two candidate fixes, for the record

1. **Scalar blinding (cheap, days; measured above).** `k1` random, `k2 = k − k1`, two multiplications.
   Needs a CSPRNG, which the module does not have — the host would pass a 32-byte blinding seed in,
   exactly as it already passes the seed and the network. Makes _correlation_ hard; does not make the
   code constant-time, and halves the spread at best.
2. **Constant-time ladder (expensive, weeks).** Complete addition formulas (no early return), a
   memory-oblivious table gather (read all entries, combine with masks), a fixed-window ladder with no
   `if` on digits, and an inversion via a fixed addition chain or Fermat exponentiation. Cost: the GLV
   speedup and the mixed-add shortcuts go away — realistically 2–5× slower per multiplication, on top
   of a full re-verification of the parity corpus.

Where the 8–21% actually sits decides between them, and the first measurement already points somewhere
specific: `ecdh_point` (one `pj_mul`) is **7.8%** while `pj_mul(k, G)` alone is **19.2%** and
`brc42_derive_priv` is **21.5%**. Same multiplication, three different spreads — so the extra variance
comes from the GLV recoding and from `scalar_add_mod_n`, not from the ladder. That is exactly the shape
blinding fixes cheaply, and exactly what a ladder alone would miss.

Acceptance test for either: the rows must come down to the floor set by `pt_mul_g_tbl` (11.9% today —
part of which is the harness itself) **in two independent runs**, with the same cases slow in both. If
a change cannot beat the noise floor, the harness has to improve before the change can be judged.

### 7. Operational costs that the 100 % goal inherits

- **Build time**: `zetac` needs ~93 min for this 40 k-line unit, against ~8 min for the native
  comparator of the same sources. Every iteration on `entry.z` costs one of those.
- **Module size**: 1.3 MB and 256 MiB reserved memory now that the curve is inside (the seed-only
  module was 113 kB). For a desktop app that is fine; for a phone it is a decision.
- **Stack**: `wasm-ld`'s 64 KiB default is too small for the curve; without `-z stack-size=8 MiB` the
  first derivation fails with `memory access out of bounds` and poisons every later call.

## Can packages from the Zorbs registry help?

**The registry exists:** <https://zorbs.io> is the official package registry for Zeta (`docs` at
`/docs`, browser at `/discover`), the `zorb` client is built into `zetac` (`zetac --zorb help`), and
the resolver answers at `GET https://zorbs.io/api/resolve?name=@crypto/bsv58&version=*`. Scoped names
are `@namespace/package`; archives are gzip'd tars at `/{name}/{version}/download`. (Checked
2026-12-06; `zorb.io` and `zorb.dev` are _not_ it — a browser game and a landing page.)

But the registry does not close the gaps above, and the reason is what is **inside** the packages:

| Package                  | Version | What the archive actually contains                                                                      |
| ------------------------ | ------- | ------------------------------------------------------------------------------------------------------- |
| `@crypto/bsv58`          | 0.2.0   | real code (`bsv58.z`, 6.4 kB) — Base58Check, i.e. part of item 2                                        |
| `@crypto/aes-gcm`        | 0.1.0   | real code (`lib.zeta`, 6.2 kB) — not needed here, the app encrypts, `core-rust` has no AEAD             |
| `@crypto/sha2`           | 0.1.0   | 67 kB of auto-converted sources incl. x86/aarch64 asm variants                                          |
| `@crypto/subtle`         | 0.1.0   | converter output that cannot compile (`pub struct Choice { (u8), }`) — **not** the constant-time answer |
| `@crypto/secp256k1`      | 0.31.1  | **registry: stub.** **Repo:** 372 lines that `use std.crypto` — our `zetac` turns those into `args()`   |
| `@crypto/bitcoin-hashes` | 0.17.0  | **stub**: `mod.z`, 110 bytes                                                                            |
| `@data/serde`            | 0.4.0   | **stub** on the registry (`mod.z` returns `"0.4.0"`); the **repo** is the real 1.0.228 conversion       |
| `@encoding/serde_json`   | 1.0.149 | **download 404s** (353 B S3 XML); the **repo** has 41 files and translates with our `zetac`             |
| `@encoding/toml`         | 1.1.2   | download 404s (337 B S3 body); the repo `murphsicles/toml` has 40 files                                 |
| `@encoding/bincode`      | 1.0.0   | real code, 14 files (~70 kB) — but **binary**, so the wrong format for a JSON backup                    |

So the one item a package could really have solved — a constant-time scalar ladder (item 6) — resolves
to an empty stub, `@crypto/subtle` is a Rust→Zeta conversion artefact rather than a working library,
and the serialisation family is either a stub or a broken download. What is real (`bsv58`, `aes-gcm`,
`sha2`, `bincode`) is already vendored here or the wrong format.

#### `@crypto/secp256k1`: checked in the repo too, and it does not help

Cloned `github.com/murphsicles/secp256k1` (v0.31.1). The file is **not** empty — 372 lines with real
`struct`/`impl` blocks, DER parsing, key and signature types. My earlier "zero functions" wording was
right about the compiled output but wrong about the cause, so here is the precise finding:

- the curve is **not** in the package: `SecretKey::public_key()` calls
  `crypto::secp256k1_pubkey_from_secret(…)` after `use std.crypto;`, i.e. a builtin of a newer compiler
  runtime. No limb arithmetic, no ladder, no table in those 372 lines;
- **our pinned `zetac` silently refuses the whole unit** — minimal reproducer:

  ```zeta
  fn main() -> i64 { return 7; }
  // → define i64 @main()

  use std.crypto;
  fn main() -> i64 { return crypto::secp256k1_pubkey_from_secret(1); }
  // → define i64 @args()      (exit 0, not one error line)
  ```

  A `use std.crypto;` at the top replaces the entire translation unit with the stub entry point
  `args()`. Compiling `src/secp256k1.zeta` — with or without a `main` appended, and also with every
  `crypto::` call replaced by a constant — gives the same one-line module. So the package is neither a
  source of constant-time code nor a usable dependency for this toolchain.

The README's "the runtime handles constant-time operations, side-channel protection, and memory
zeroization" is a claim about a runtime we cannot inspect, and the runtime it needs is not the one we
have. That closes the last external lead for item 6: a constant-time ladder has to be **written here**.

**Careful with `exit=0` from `zetac`.** The same silent substitution is how a library file "compiles
fine" while producing no code at all — which is why every check in this repository looks at the emitted
functions, not at the exit code.

**But the registry is not the source — GitHub is.** Every reserved namespace maps to
`github.com/murphsicles/<name>`, and there the serialisation crates are complete: `serde` 1.0.228
(36 files), `serde_json` 1.0.149 (41 files: `de`, `ser`, `value`, `number`, `raw`, `lexical`, only
three `[unsupported item]` markers in 37 files), `toml` (40 files), `bincode` (17 files).

Measured, not assumed — because `exit=0` from `zetac` means nothing (see the trap above):
`serde_json/src/lexical/digit.zeta` emits its two functions, `src/number.zeta` (14 kB) emits **none**
while still exiting 0. So _parts_ of the crate translate and the whole crate as one unit is
**unverified** — establishing it means building a real unit, which is exactly the ~90-minute loop this
repository uses for `entry.z`.

So item 5 is not blocked by _missing sources_ — it is a **decision**, and the argument against it is
the same as before: the vault is read by other wallets and by humans, and swapping a battle-tested
`serde_json` for a converted port whose unit build nobody has proven is a risk taken for no functional
gain. Notes on the registry and the cloned copies are in `C:\zeta-complete\ZORBS.md`.

On top of that, `zetac` in this repository does **not** resolve `[dependencies]`: the build scripts
concatenate `vendor/*/order.txt`, and `zorb.toml` is metadata only. A dependency listed today would be
silently ignored — the honest state of `[dependencies]` here.

| Item                          | Would a package help?                   | What we would accept                                                            |
| ----------------------------- | --------------------------------------- | ------------------------------------------------------------------------------- |
| 1–2 key record, address, xpub | Not really — our ABI, our bytes         | `@crypto/bsv58` is the only candidate, and `vendor/` already has an equivalent  |
| 3 ECDH                        | Only via item 6                         | a constant-time scalar library                                                  |
| 4 generate/validate           | No — must stay host-side                | nothing                                                                         |
| 5 vault / backup files        | Only a vetted JSON implementation       | nothing we would want, and none of the serde packages on Zorbs even downloads   |
| 6 constant-time scalars       | **Yes — and it is not in the registry** | a secp256k1 scalar ladder with constant-time claims _and_ a bench we can re-run |

Supply-chain rule for any such package: it must be diffable, buildable by the pinned toolchain, pinned
by hash, and pass `npm run test:zeta` plus `npm run timing:zeta` (flat table) before it replaces one
line of `vendor/`. A name that resolves proves nothing — `@crypto/secp256k1` resolves and is empty.
Notes on the registry itself are kept in `C:\zeta-complete\ZORBS.md`.

## Definition of done, if we keep going

1. ~~`mz_derive_key` writes the record; `derive:zeta` compares every field per corpus case.~~ **Done**
   — as `key=value` text rather than a binary layout, and the module also formats `xpub`/`address`.
2. ~~The module produces `xpub`/`address` itself and `derive:zeta` compares the strings.~~ **Done.**
3. ~~`deriveThroughSeed` shows the **Zeta** record and keeps Rust only as the comparator.~~ **Done.**
4. ~~ECDH/scan move over, or the README states permanently that they stay on Rust and why.~~ **Decided:**
   they stay on Rust until item 5 is solved, and the backup stays permanently — the reasons are
   written down above, not implied.
5. `npm run timing:zeta` is flat in two runs, or the switch stays a development switch — with this file
   and `SECURITY.md` saying so.

Items 1–3 are finished: the page now shows the key Zeta derived, and Rust only checks it. Item 4 is a
decision as much as work. **Item 5 is the one that decides whether "100 % Zeta" ever ships to a
user** — until the scalar multiplication stops branching on secret digits, the switch stays off in
releases no matter how much of the pipeline moved.
