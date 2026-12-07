# BIP-39 passphrases and 24-word mnemonics

## Short answer

A 24-word mnemonic does **not** limit the passphrase. BIP-39 treats the mnemonic sentence and
passphrase as separate inputs to PBKDF2. The current 16-byte passphrase limit in this Zeta
implementation is an implementation constraint, not a BIP-39 rule and not a consequence of using
24 words.

## What BIP-39 computes

The mnemonic words encode entropy and a checksum. A 24-word mnemonic represents 256 bits of
entropy plus an 8-bit checksum, split into 24 groups of 11 bits. That determines the mnemonic; it
does not allocate or consume space for a passphrase.

The seed is calculated separately:

```text
PBKDF2-HMAC-SHA512(
  password   = NFKD(mnemonic sentence),
  salt       = NFKD("mnemonic" + passphrase),
  iterations = 2048,
  output     = 64 bytes
)
```

The mnemonic is the PBKDF2 password. The passphrase is part of the PBKDF2 salt. The resulting seed
is always 64 bytes, regardless of the mnemonic word count or passphrase length. An empty
passphrase is valid; every other passphrase also produces a valid, different seed. BIP-39 cannot
tell whether a passphrase is the one the user intended.

The [BIP-39 specification](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki#user-content-from-mnemonic-to-seed)
defines this derivation and gives the 12-to-24-word mapping.

## Why this Zeta code used to stop at 16 bytes — and why it no longer stops at all

The original Zeta source declared `BIP39_PASS_MAX = 16` and took the passphrase as **two packed
64-bit words** (`p0`, `p1`): a fixed-size input, not a protocol rule. The mnemonic sentence has its
own, separate capacity (`BIP39_SATZ_MAX = 224` bytes); the two limits are not shared, so a 24-word
phrase never made the passphrase limit smaller.

A second, harder bound sat underneath: the PBKDF2 in this translation unit hashed `salt ‖ counter`
in **one** SHA-512 block, so the salt (8 + passphrase bytes, plus the 4-byte counter) had to fit
64 bytes — 52 passphrase bytes. That was an artefact of `hmac512_1block` assuming a short message,
not a property of PBKDF2.

That assumption is gone. `vendor/bip39/pbkdf2.z` now has:

- `sha512_mem(st, buf, len)` — SHA-512 over `len` bytes from host memory, chained over as many
  128-byte blocks as needed, with the final block padded by 0x80, zeros and the 64-bit bit length.
- `hmac512_mem(st_in, st_out, buf, len)` — HMAC-SHA512 over a message of any length. The outer hash
  stays one block because it always covers exactly the 64-byte inner digest.
- `pbkdf2_sha512_64_mem(st_in, st_out, salt, slen, rounds)` — PBKDF2 with a salt of any length.

Only the **first** round needs this: PBKDF2 asks for 64 bytes, so the block counter is always 1, and
every later round hashes exactly one 64-byte value (`hmac512_round64`, untouched). The extra cost of
a long passphrase is therefore one compression per 128 salt bytes, once — the 2048 rounds do not
change. `bip39_seed_mem` (salt from memory) and `bip39_seed_bytes` ("mnemonic" ‖ NFKD passphrase)
build on it, and there is **no length cap left**.

Two consequences worth stating plainly:

- **The caller normalises.** Zeta carries no Unicode tables, so `bip39_seed_bytes` expects the
  passphrase **already NFKD-normalised** as UTF-8. Rust (`bip39::mnemonic_to_seed`) normalises
  internally; an adapter in front of Zeta must do the same or the two sides derive different seeds.
- **“Unlimited” means no arbitrary cap.** What remains is memory and the size of the caller's
  buffer — exactly what the Rust side is bounded by too. If the app ever sets a product limit, it
  must be explicit and counted in UTF-8 bytes **after** NFKD normalisation: a character count is not
  a byte count, and normalisation can change the encoded length.

## What feature parity requires

The Zeta side must accept the normalised passphrase as a pointer-and-length byte input, build the
salt and compute PBKDF2 for salts longer than one block, and never truncate, wrap, silently
substitute or fall back to an empty passphrase.

Two entry points exist, and they differ only in how the sentence arrives:

- `bip39_seed_bytes(n, words, pass_ptr, pass_len)` — the sentence as BIP-39 word **indices** (what
  the parity corpus uses, and what `bip39_seed` with packed `p0`/`p1` still wraps).
- `bip39_seed_phrase_mem(phrase_ptr, phrase_len, salt_ptr, salt_len)` — the sentence as **UTF-8
  text**, which is what a host actually holds; `src/entry.z` exports it as `mz_bip39_seed`. The
  comparator runs both and fails if they disagree, so the export path is never the untested one.

The parity suite pins exactly that, with an independent oracle plus Rust and Zeta on both sides of
every boundary:

| Case  | Passphrase                                     | Length                                              |
| ----- | ---------------------------------------------- | --------------------------------------------------- |
| `k6`  | _(none)_                                       | 0                                                   |
| `k8`  | `0123456789abcdef`                             | 16 (old packed limit)                               |
| `k9`  | `0123456789abcdefg`                            | 17 (first byte the old code dropped)                |
| `k10` | 52-char alphabet run                           | 52 (old one-block salt limit)                       |
| `k11` | `café ﬁ`                                       | 9 after NFKD — precomposed `é` and the `ﬁ` ligature |
| `k12` | the 52-byte passphrase on a **24-word** phrase | 52                                                  |
| `k13` | 64 × `A`                                       | 64 (second salt block)                              |
| `k14` | 200 × `B`                                      | 200 (three salt blocks)                             |
| `k15` | 500 × `C`                                      | 500 (many salt blocks)                              |
| `k16` | 40 × `é`                                       | 120 after NFKD (long **and** normalised)            |

`k11` and `k16` prove the contract from the previous section: the generator hands Zeta the NFKD
bytes, Rust normalises the raw string itself, and both must land on the same seed. `k12` answers the
question that started this document: the passphrase length is independent of the word count — a
24-word mnemonic takes the same passphrase as a 12-word one. See
[`compare/README.md`](compare/README.md).
