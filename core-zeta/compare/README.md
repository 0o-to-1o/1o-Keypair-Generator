# Zeta parity test

The test compares the native Zeta build with `core-rust` and frozen oracle values.

```sh
npm run test:zeta
npm run test:zeta:nobuild
```

The first command generates seventeen cases, compiles the vendored Zeta sources, and compares 16
fields per case. The second reuses the Linux binary in `ZETA_BUILD_DIR` (default:
`/tmp/1o-keypair-generator-zeta`).

On Windows, the build and binary run in WSL. Set `WSL_DISTRO` if the distribution name differs
from `archlinux`. Linux runs the build natively.

The test covers:

- BIP-39 mnemonic-to-seed conversion, including passphrase lengths from 0 to 500 bytes (the salt
  spans several SHA-512 blocks) and Unicode passphrases whose NFKD form differs from what was typed.
- BIP-32 root and child key derivation, extended keys, addresses, and fingerprints.
- BRC-42 shared secret, tweak, identity key, and payment address.
- The suffix scan (`mz_ecdh_range`, five scans in `scans[]` of `chain-cases.json`): counter suffixes,
  a suffix that carries its own prefix (no nonce slot), the BRC-29 wording, a random segment with a
  scan starting at 995, and a testnet run. `freeze-scan.mjs` writes their expectations from
  `core-rust` (`--check` fails on drift), so the module is never its own oracle.
- Counter and child-address suffixes, optional nonces, and both mainnet and testnet.

`k8`–`k16` pin only the seed against the oracle: the point of those cases is that the passphrase
reaches PBKDF2 unchanged, so the following stages are compared between Rust and Zeta (which must
agree on all 16 fields anyway). `k12` repeats a long passphrase on a 24-word phrase; `k13`–`k16`
push the salt across one, two and many 128-byte blocks.

Each field must agree across Rust, Zeta, and the frozen oracle. The source-built native comparator
also verifies that the derived private key and public point represent the same identity.
