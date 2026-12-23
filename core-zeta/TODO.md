# TODO — what is left before "the app runs on Zeta"

This is the pick-up list for anyone who wants to continue. Every item names the file, the acceptance
test and the trap that cost time the first time round. Context and the why are in
[NOTICE.md](NOTICE.md); the measurement protocol is in [README.md](README.md).

Status: the **card key** (seed → path → point → `xprv`/`xpub`/address → depth/fingerprint) is derived
by Zeta and verified against the parity corpus. The **payment keys** are Zeta as well — the single
BRC-42 derivation (`mz_ecdh`) and the suffix scan (`mz_ecdh_range`). What is left is Zeta's
constant-time story: the scalar code still branches on secret digits (P1 covers the paths the app
uses, not the vendored library as a whole).

---

## P0 — Make the measurement trustworthy — **DONE**

The same binary, same path, once reported **19.2%** and once **6.9%**; `brc42_derive_pub` reported 8.9%
and then 38.6%. That was the harness, not the code: µs resolution, all rounds of one case measured
back-to-back (so drift landed on a single case), no warm-up, no pinning, every path in one process.

What changed (`src/timing.z`, `compare/timing.mjs`, `toolchain/zenith_runtime.c`):

1. **`get_time_ns()`** on `CLOCK_MONOTONIC_RAW` instead of `get_time_us`.
2. **Interleaved rounds** — one round over all cases, repeated; the minimum per case is kept, so drift
   hits every case equally.
3. **Warm-up pass** per path before the first measured round.
4. **`taskset -c <nproc-1>`** — the CPU count is read _inside_ WSL (`nproc`), not from the Windows side,
   where an out-of-range index silently fails the run; plus the whole binary is repeated and the
   per-case minimum across runs is kept (`TIMING_RUNS`, default 3).
5. **One path per process** (`TIMING_ONLY`) — the translated code allocates per aggregate return and
   never frees, so a run of every path in one process was killed by the OOM killer at ~11.7 GB RSS.
6. **Bump arena** in the native runtime — ~20 ns per allocation instead of a `malloc` per aggregate.
7. **Median + IQR** next to min/max, and the **indices** of the fastest/slowest cases, so a second run
   can tell a real dependency (same indices) from noise (moving indices).

**Acceptance met:** two consecutive runs agree within ~1–3 points on every row (table under P1).

## P1 — Make the scalar layer non-leaky — **DONE for every path the app uses**

Two consecutive runs (`npm run timing:zeta`, 24 scalars, per-case minimum over 3 runs):

| path                                | run A | run B | time    | role                     |
| ----------------------------------- | ----- | ----- | ------- | ------------------------ |
| `pj_mul_g_ct` (derivation)          | 6.0%  | 6.6%  | 1.05 ms | **used**, replaced table |
| `pj_mul(k, G)` GLV (ECDH)           | 6.3%  | 6.6%  | 1.88 ms | **used**                 |
| `ecdh_point` (shared secret)        | 8.1%  | 10.7% | 1.91 ms | **used**                 |
| `brc42_derive_pub` (scan row)       | 4.6%  | 5.8%  | 2.98 ms | **used**                 |
| `brc42_derive_priv` (spending side) | 7.4%  | 6.6%  | 1.95 ms | **used**                 |
| `pj_mul_ct` (constant-op ladder)    | 7.0%  | 6.2%  | 1.04 ms | building block           |
| `pt_mul_g_tbl` (16 KiB table)       | 10.6% | 7.9%  | 0.85 ms | reference, replaced      |
| `pj_mul_g` (double-and-add)         | 12.4% | 12.6% | 2.70 ms | reference, unused        |
| `pj_mul_naive` (no GLV)             | 16.3% | 17.5% | 5.21 ms | reference, unused        |

The three rows above 10% are **reference implementations the app no longer calls**; they stay in the
table so the improvement is auditable.

**What was wrong, and what fixed it** — in this order, each verified before the next step:

1. **Most of the original "leak" was the harness.** With P0 in place the paths the app uses were already
   at 6–8%, not 19–21%. A change made against the old numbers would have "improved" an artefact.
2. **The derivation's fixed-base table was the widest used path** (10–14%). Replaced by a
   constant-op ladder, `pj_mul_ct` in `vendor/zeta-crypto/ct.z`: always add, then select with a mask —
   `r = 2r; t = r + P; r = select(r, t, bit)`, i.e. 256 doublings + 256 additions for every scalar.
   18% slower than the table (1.05 ms vs 0.85 ms), **flatter** (6% vs 8–14%): the right trade for a key
   derived once.
3. **`pj_mul_ct` is 5× faster than `pj_mul_naive`** (1.05 ms vs 5.21 ms) and 1.8× faster than the GLV
   path — the mixed-add formula is cheaper than the GLV recoding. Surprising; measured twice.
4. **The affine conversion was _not_ the problem.** A Fermat inversion (`fe_inv_ct`, p−2 as a public
   exponent) is correct but added ~3.5 ms and made `ecdh_point` _worse_ (4.6 ms / 18.5% vs 1.9 ms /
   8.1%). Reverted: `pj_to_affine` with the existing `fe_inv` is fine here. `fe_inv_ct` stays in `ct.z`
   as a verified building block, explicitly **not wired**.

**Correctness gates that ran green after every step:** `bash core-zeta/compare/build-timing.sh ct_check`
(49 verdicts — `pj_mul_ct` against `pj_mul` **and** `pj_mul_naive` for 1, 2, 3, n/2, n−1 and 40 random
scalars, plus `pt_mul_g_ct` against `pt_mul_g_tbl`) and `npm run test:zeta` (272 field comparisons,
17 cases, 0 deviations).

**Still open under P1, honestly:**

- `ecdh_point` at 8–11% is at this harness's noise floor; whether the residue is the multiplication or
  the HMAC/invoice around it has not been isolated.
- The **WebAssembly module must be rebuilt** (`npm run zeta:wasm`, ~90 min) for the app to pick up
  `ct.z` and the new `entry.z`. Until then the browser runs the old table multiply.
- `zeta_runtime.c` (wasm) still has the header-per-allocation allocator; the bump arena exists only in
  the native runtime, because it changes wiping behaviour and needs its own review.

## P2 — ECDH / BRC-42 on Zeta — **DONE (single derivation)**

`mz_ecdh(seed, path, cp33, invoice, net, out, cap)` in `src/abi.z` writes `shared`, `tweak`, `ipk`,
`iaddr`, `pubkey`, `address`, `caddr` as `key=value` text. The **invoice text is passed in** rather
than composed: `2-<level>-<protocol>-<prefix> <suffix>` (BRC-29) versus `prefix/suffix` (ours) is
policy, and the host already knows which one the user picked — Zeta only hashes it.

Verified against the corpus on two cases (`src/ecdh_check.z`, native): `k0` (12 words, counter
suffix) and `k4` (5-level path, `subscription/42/[nonce]`) — **all seven fields identical** to
`chain-cases.json`.

In the app: `api.deriveEcdh` computes Rust **and** Zeta and compares all seven fields
(`src/services/keypair-api.ts`); the object shown is the Rust one, because it carries the WIFs, which
are an encoding and not a derivation. `src/services/zeta-backend.ts` gained `deriveEcdhRecord`.

## P2b — The suffix scan on Zeta — **DONE**

`mz_ecdh_range(seed, path, cp33, tpl, tplLen, noncePath, nonceLen, first, count, net, out, cap)` in
`src/abi.z` is the recovery listing: one payment address per suffix, up to the 2 000-row ceiling.

The invoice problem was the interesting one. `mz_ecdh` takes a **finished** invoice because the
wording is policy — but a scan would need 2 000 finished invoices for one derivation loop. So the
scan takes a **template**: `{i}` is replaced by the row index _inside_ the module. Whether that
template reads `2-<level>-<protocol>-<prefix> {i}` (BRC-29) or `<prefix>/{i}` (our raw form), and
whether a random segment follows, is decided by the host — the template arrives complete.

Cost: the identity key and the shared point are computed **once**. `brc42_tweak` would repeat the ECDH
on every call, so the row uses `mz_tweak_from(shared33, invoice)` — one HMAC, one scalar addition, one
multiply per row. The nonce slot `<noncePath>/2/<index>` is one non-hardened child per row.

- `src/ecdh_range_check.z` (native) prints the rows for five corpus scans; **every row identical** to
  `core-rust/src/ecdh.rs`, including the testnet case, a 5-level path, a scan starting at 995, a BRC-29
  invoice and one without a nonce slot.
- `compare/freeze-scan.mjs` freezes those rows from core-rust into `chain-cases.json`
  (`scans[].expected.rows`) and can `--check` for drift — the module is never its own oracle.
- `compare/ecdh.mjs` (`npm run ecdh:zeta`) runs the same scans through the built module.
- In the app: `api.deriveEcdhRange` composes the template, calls `deriveEcdhRangeRecord`, and compares
  index, invoice, nonce address, public key and address per row — the invoice comparison is what
  catches a drift in the composer, which lives on the JS side.

**Decision — the nonce address:** Zeta derives `<noncePath>/2/<index>` for every row; whether the row
_shows_ it stays with the host (`suffixIsIndex`, the rule of `suffix_is_index` in core-rust). A suffix
like `7/[i]` names no nonce slot, and a row must show nothing rather than an address that belongs to a
different idea. Keeping that rule in one place beats deriving it in two.

## P3 — `deriveRange` through the key record — **DONE**

`deriveRangeThroughSeed` now runs **every row** through `mz_derive_key` and compares the address
against Rust's row (`src/services/keypair-api.ts`). The scan is capped, the derivation is ~1 ms, and it
catches what the seed-only check could not: a wrong `xprv`/`xpub`/address for one row while the seed is
right. Acceptance: the existing range tests plus a corpus case at 20 rows.

`api.deriveRange` / `deriveRangeFromSeed` (`src/services/keypair-api.ts`) still go through the Rust
range path. `mz_derive_key` per row would cover it; the scan is capped, so the cost is bounded.
Acceptance: the existing range tests plus a corpus case at 20 rows.

## P4 — Mobile budget — **DONE (decision + change)**

What the module asks for, and what changed:

| item           | before  | now        | why                                                                                                        |
| -------------- | ------- | ---------- | ---------------------------------------------------------------------------------------------------------- |
| initial memory | 256 MiB | **64 MiB** | a WebView on a phone reserves that much; 64 MiB is enough for one derivation (the arena is reset per call) |
| stack          | 8 MiB   | 8 MiB      | `wasm-ld`'s 64 KiB default fails the _first_ derivation                                                    |
| module size    | 1.3 MB  | ~1.5 MB    | the curve is inside; grows with `mz_ecdh`                                                                  |

64 MiB is a **reservation**, not a measurement: the module only touches what a call allocates. If
Android still complains, the next knob is `--max-memory` plus a smaller `-z stack-size`, and the honest
way to choose it is to run one derivation on the device and read `zeta_arena_live()`.

Not done here: the wasm runtime (`zeta_runtime.c`) still has the header-per-allocation allocator. The
bump arena exists only in the native runtime, because it changes wiping behaviour — that change needs
its own review, and it is the single biggest performance item left on the wasm side.

## Deliberately NOT on this list

- **Backup / vault JSON stays on Rust.** `0o.card-backup` and `0o.vault` are read back by other
  wallets and by humans; a converted `serde_json` port would be new code on the one path where silent
  corruption costs a wallet, for no functional gain. There are usable sources
  (`github.com/murphsicles/serde_json`, 41 files) — a unit build is unproven, and that is fine.
- **`generate` / `validate` stay host-side.** Entropy must come from the OS CSPRNG (a wasm module has
  no randomness source), and the words are a mapping, not crypto: Zeta returns indices and the host
  maps them through whichever list it holds — that is what makes a custom wordlist work without a
  rebuild.

---

## Toolchain traps (each one cost a build cycle)

1. **`zetac` exits 0 on code it cannot translate.** A file starting with `use std.crypto;` produces a
   module whose only function is `args()`. Always count the emitted `define`s.
2. **Build cost** ~90 min for the 40 k-line unit (native comparator: ~8 min). Budget one cycle per
   `entry.z` change.
3. **`wasm-ld` duplicate symbols**: `mem_get8`/`mem_set8` live in `wasm_host_mem.ll` only. Defining
   them twice fails at link, not at translate.
4. **Stack size**: without `-z stack-size=8 MiB` the first derivation throws
   `memory access out of bounds` and poisons every later call.
5. **i64 ABI**: the module is raw `wasm-ld` output, so every export and **every host import** takes and
   returns `BigInt`. A `Number` throws `Cannot convert … to a BigInt`; an import that returns a
   `Number` throws the same way.
6. **`text_in`/`hex2` pull in `env.snprintf`.** `mz_derive_key` reads address characters with `schar`
   to avoid it; the currently published artefact still declares that one import (implemented narrowly
   in `src/services/zeta-backend.ts`, `%c`/`%d`/`%ld`/`%0Nx` only).
7. **`n_sub` is a plain 256-bit subtraction with wraparound**, not mod n, and `n_cmp` returns 2/1/0 —
   not 1/0/−1. Both are easy to get wrong when building a scalar identity.
8. **Do not compare points by struct equality**: a `Pt`/`P8` is a struct of four limbs.
   `src/blind.z` compares through `pubkey33_bytes` + `io_buf_eq`.
9. **`zetac` does not resolve `[dependencies]`** — builds concatenate `vendor/*/order.txt`, so a
   `zorb add` changes nothing yet. Registry packages can be stubs or 404s; clone the GitHub repo.

10. **Every aggregate return allocates, and nothing is ever freed.** That is why the harness needs one
    path per process and why a full run died at 11.7 GB. The native runtime now bump-allocates
    (zenith_runtime.c); the wasm one does not yet.
11. **`Add-Content` writes CRLF.** A line ending up as `ct.z` + CR in `vendor/*/order.txt` makes the build
    fail with "Missing ordered source" — _and the message goes into the generated unit file_, so the
    script looks silent. Write ordering files with LF and no BOM.
12. **`taskset -c N` must use a CPU that WSL actually has** — read `nproc` inside the distro, not the Windows core count.

## How to run it

```sh
npm run test:zeta                 # Rust vs Zeta vs frozen oracle (17 cases, 272 comparisons)
npm run derive:zeta               # the built module must derive every corpus record
npm run check:zeta-wasm           # ... and every corpus seed
npm run indices:zeta -- --wasm    # word indices + checksum through the module
npm run timing:zeta               # TIMING_RUNS=3 by default; use --no-build to reuse
bash core-zeta/compare/build-timing.sh ct_check  # constant-time ladder vs both references (~7 min)
bash core-zeta/compare/build-timing.sh blind     # the blinding experiment (native, ~7 min)
```
