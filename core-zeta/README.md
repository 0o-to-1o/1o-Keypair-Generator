# Zeta parity

`core-rust/` is the production implementation. `core-zeta/` is a parity-only test harness; it is
not wired into the app. The Zeta export in `src/entry.z` is still a scaffold.

The required Zeta modules are vendored under `vendor/`. The pinned Linux x86_64 compiler and its
license are in `toolchain/`; no other checkout is required. See [NOTICE.md](NOTICE.md) for source
and compiler details.

## Parity test

Run from the repository root:

```sh
npm run test:zeta
```

This builds the native Zeta comparator, then checks the 8 frozen cases against both `core-rust`
and the independent oracle. On Windows, the build and comparator run in WSL; set `WSL_DISTRO` if
the distribution is not named `archlinux`. `ZETA_BUILD_DIR` can select a Linux-side build folder.

To reuse the existing comparator binary:

```sh
npm run test:zeta:nobuild
```

The native test requires a C compiler, LLVM 21 `llc`, and the system zstd/zlib development
libraries. Rust and Node.js are required by the repository's normal test commands.

## WASM scaffold

`bash core-zeta/build.sh` builds `build/keypair_generator.wasm` from the same vendored sources.
This only verifies the Zeta-to-WASM build path: `mz_derive_pubkey` is not implemented and the
module is not used by the app. The build requires LLVM 21 with `wasm-ld`.

`zorb.toml` is package metadata. The current compiler does not resolve its `[dependencies]`;
the build scripts concatenate the local vendored modules instead.
