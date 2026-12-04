//! Offline keypair generation for Bitcoin SV (BIP-39 seed phrase, BIP-32 key derivation).
//!
//! This crate is the whole security-relevant surface of the app: it has **no** I/O, **no**
//! network access, **no** global state and **no** timing side channels we control. Every
//! function is a pure transformation of its arguments, which is what makes it reviewable.
//!
//! Layers:
//! * [`bip39`] — entropy ⇄ mnemonic (checksum correct) and mnemonic → 64-byte seed (NFKD).
//! * [`entropy`] — where the entropy comes from (OS CSPRNG, dice, coin, hex, mouse) and how
//!   user entropy is combined with the CSPRNG.
//! * [`bip32`] — extended keys (78-byte payload, base58check) and the derivation step.
//! * [`derive`] — path normalisation plus address/WIF/fingerprint helpers.
//! * [`seal`] — a seed that cannot be swapped out and whose page can never change again.
//! * [`backup`] — the JSON file, compatible with the `0o.card-backup` v1 format.
//!
//! Non-goals, on purpose: this is **not** a wallet. It never signs, never connects, never
//! persists a seed. The UI is responsible for asking the user where to write a backup.
//!
//! Everything here is dependency-light on purpose: `secp256k1`, `sha2`, `ripemd`, `hmac`,
//! `pbkdf2`, `bsv58`. No networking crate, no wallet framework — so the same code builds for
//! the desktop shell and for `wasm32` (see [`keypair-generator-wasm`]).

pub mod api;
pub mod backup;
pub mod bip32;
pub mod bip39;
pub mod derive;
pub mod ecdh;
pub mod entropy;
mod error;
pub mod seal;
pub mod vault;

pub use error::{Error, Result};

/// Version of the generator, embedded in exported files.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
