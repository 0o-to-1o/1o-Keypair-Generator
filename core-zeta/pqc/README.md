# pqc — SLH-DSA in Zeta

A post-quantum **verifier** in pure Zeta: SLH-DSA-SHA2-128s (FIPS 205), the scheme the first
post-quantum BSV spend used.

This is **preparation, not a feature**. Nothing in the product uses it, no build depends on it,
and it is not wired into the app: `core-zeta/build.sh` does not know this folder, no `order.txt`
lists it, and the wasm module the app ships never sees it. It lives on the branch
`feat/pqc-slh-dsa` only, so it cannot reach `test` by accident.

It exists because the claim is cheap to test and worth having settled: *can Zeta check a
post-quantum signature?*

The answer is measured below on the only oracle that matters — a real mainnet spend.

## The oracle

Transaction [`f8054eef…2a64`](https://bananablocks.com/tx/f8054eef217bcf9e598283b3dbde95e105f50629633040be69d9cd0b80b12a64)
(block 978,965) spends the 188,836-byte lock `a28f63fa…cf7f:0`. Its unlocking script is four pushes:

| # | bytes | meaning |
|---|---|---|
| 0 | 7,856 | SLH-DSA-SHA2-128s signature (exact FIPS 205 length) |
| 1 | 32 | `PK.seed ‖ PK.root` |
| 2 | 72 | DER ECDSA signature **with** its sighash byte (`0x41`) |
| 3 | 33 | compressed secp256k1 public key |

The lock is the Rúnar `SPHINCSWallet` contract: it needs a valid ECDSA signature **and** a valid
SLH-DSA signature over *those exact ECDSA bytes* (`slh_verify_internal`, no
`0x00 ‖ len(ctx) ‖ ctx` prefix). Breaking secp256k1 alone does not move the coins.

Those bytes are the whole test vector. `fixtures/spend-f8054eef.hex` is the raw transaction;
`gen-vectors.mjs` cuts the four pushes out of it and writes `src/vectors.z`.

## Run

```bash
bash core-zeta/pqc/run.sh       # WSL: vendored zetac, llc 21, cc
```

Expected output:

```
built /tmp/0o-pqc/pqc (148896 bytes) from 2647 lines
44997
exit=1
```

The number is microseconds for one verification. `exit=1` means all four checks held:

| check | expectation | exit if not |
|---|---|---|
| the on-chain signature verifies | accepted | 10 |
| signature truncated by one byte | rejected | 14 |
| one bit flipped inside the signature | rejected | 11 |
| one bit flipped inside the message | rejected | 12 |
| the untouched pair, after both restores | accepted | 13 |

20…22 mean the fixture itself did not parse.

For intermediate values (H_msg digest, FORS key, the seven layer roots), build with
`PQ_DEBUG=1 bash run.sh` and compare against the reference implementation — that is how the
divergences below were found.

## Layout

| file | role |
|---|---|
| `src/slh_dsa.z` | the verifier: SHA-256 over memory, tweakable hash, WOTS+, FORS, XMSS, H_msg |
| `src/kat.z` | the four checks above, with the arena layout in one place |
| `src/dbg.z` | the same steps with intermediates printed (`PQ_DEBUG=1`) |
| `src/vectors.z` | generated: 7,856 + 32 + 72 bytes as `put64` calls (~1,025 lines) |
| `fixtures/spend-f8054eef.hex` | the transaction, downloaded from bananablocks |
| `gen-vectors.mjs` | fixture → `src/vectors.z`; asserts every push length and the `0x41` |

Parameters are hard-wired to the 128s set: `n=16, h=63, d=7, hp=9, a=12, k=14, w=16, len=35`.

## What it costs

**≈45,000 µs** per verification in this build (44,997 measured; the free-standing copy in
`zeta-complete` reports 38,293 — different runtime objects, same code). That is ~2,100 SHA-256
compressions: 182 for FORS, ~1,900 for the seven WOTS+ layers. Most of the time is not the
compression itself but the byte-level plumbing — `pq_thash` composes ~86 bytes per hash through
`mem_get8`/`mem_set8` calls that do not inline across the object boundary.

For comparison: the same verification inside V8 takes ~30 ms, so Zeta is not paying a
performance penalty here. For a *script* neither number matters — the node runs the Rúnar
contract, not this file.

## What is missing, on purpose

- **Key generation and signing.** Needs `PRF` (not just `T`), HMAC-SHA-256 for `PRF_msg`, and the
  top XMSS tree: 2^9 WOTS+ leaves × 1,005 hashes ≈ 500k compressions. That is a separate step and
  a different risk profile — a wrong signature is louder than a wrong root, but a wrong *seed*
  derivation is silent and permanent.
- **The other five parameter sets** (128f, 192s/f, 256s/f). They differ in constants only, except
  that 192/256 use `n=24`/`n=32` and need `SHA-256`/`SHA-512` variants accordingly.
- **The contract side.** This file verifies; it does not build the 19 KB/188 KB lock scripts, and
  it deliberately does not know about ECDSA.

## Three traps, measured

Recorded because each one cost a debugging round and will cost the next reader the same:

1. **`mem_get`/`mem_set` are i64-element access, `mem_get8`/`mem_set8` are byte access.** The
   word variants write eight bytes each, so `sha256_compress_to(out, …)` does *not* produce 32
   digest bytes at `out` — it writes eight i64 slots holding the u32 words. Byte layout needs the
   `P8` value or an explicit `pq_wr32`. And the v1.0.23 runtime defines none of the four:
   link `tmp/toolchain/zeta_rt_mem.o` (free-standing repo) or `core-zeta/toolchain/zeta_runtime.c`
   (this one), whichever provides `mem_get`.
2. **The LLVM shim belongs to `zetac` only.** With
   `zeta-llvm-missing-targets.so` preloaded, `llc` reports `Registered Targets: (none)` and
   refuses every triple. Set `LD_PRELOAD` for the compiler call, never export it.
3. **The reference's `H_msg` seed is 64 bytes**, not 48: `R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖
   PK.root ‖ M)`. Reading `concat(R, pkSeed, inner)` as three n-byte fields silently truncates
   the 32-byte inner hash and shifts the counter — the digest then looks plausible and is wrong.

Plus one of our own: the first test arena laid `pair` (32 bytes) over the start of `roots`
(224 bytes). The algorithm was right, the buffers were not. Printing `forsPk` and the fourteen
roots against the reference localised it in one run — that is what `dbg.z` is for.

## Provenance

Ported from the Rúnar reference implementation (`runar-sphincs-wallet/slh-dsa.js`, commit
`f906b348`, MIT) that the `SPHINCSWallet` verifier checks, mirrored in
[sirdeggen/PQC-demos](https://github.com/sirdeggen/PQC-demos). The construction is the SHA2
instantiation with the **22-byte compressed address**:

```
T(pkSeed, ADRS, M) = SHA-256(pkSeed ‖ 0^(64-n) ‖ ADRSc ‖ M)[:n]
```

Faithfulness to that construction — not to the FIPS text in isolation — is what makes the on-chain
signature verify, and it is the only thing this module claims.
