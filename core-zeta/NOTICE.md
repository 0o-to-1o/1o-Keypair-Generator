# Zeta parity sources

The Zeta crypto and BIP-39 modules in `vendor/` are included under the repository's MIT license.
They were copied from the ZetaSV source snapshot at commit
`399993c889febd8bb89f41d19e5641c5b242362a`.

The `toolchain/zetac-linux-x86_64` compiler is distributed under the MIT license; see
[`toolchain/ZETAC-LICENSE`](toolchain/ZETAC-LICENSE). Its SHA-256 is
`a30c028552c9dbc4b6ab1502ea4301f8ecb4b7549848ce14c2a1588ad76b103f`.

The native parity harness also includes the ZetaSV runtime support source from the same
snapshot. It is used only by the parity test binary and is not part of the application.
