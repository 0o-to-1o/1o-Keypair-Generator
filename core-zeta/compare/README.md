# Zeta parity test

The test compares the native Zeta build with `core-rust` and frozen oracle values.

```sh
npm run test:zeta
npm run test:zeta:nobuild
```

The first command generates eight cases, compiles the vendored Zeta sources, and compares 16
fields per case. The second reuses the Linux binary in `ZETA_BUILD_DIR` (default:
`/tmp/1o-keypair-generator-zeta`).

On Windows, the build and binary run in WSL. Set `WSL_DISTRO` if the distribution name differs
from `archlinux`. Linux runs the build natively.

The test covers:

- BIP-39 mnemonic-to-seed conversion.
- BIP-32 root and child key derivation, extended keys, addresses, and fingerprints.
- BRC-42 shared secret, tweak, identity key, and payment address.
- Counter and child-address suffixes, optional nonces, and both mainnet and testnet.

Each field must agree across Rust, Zeta, and the frozen oracle. The source-built native comparator
also verifies that the derived private key and public point represent the same identity.
