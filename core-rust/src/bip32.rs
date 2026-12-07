//! BIP-32 extended keys — the 78-byte payload, its base58check form, and the single
//! derivation step a keypair generator needs.
//!
//! This replaces `nour`'s `ExtendedKey`. The rules that decide interoperability fit on one
//! screen, and a reviewer can check each of them against BIP-32 without reading a wallet:
//!
//! ```text
//! 0..4    version bytes       xprv/tprv (private) or xpub/tpub (public)
//! 4       depth               0 for the master, +1 per step
//! 5..9    parent fingerprint HASH160(parent public key)[0..4]
//! 9..13   child number       big-endian, bit 31 set = hardened
//! 13..45  chain code
//! 45..78  key data           0x00 ‖ private key (33 B) or the compressed public key
//! ```
//!
//! Two details are easy to get wrong and are therefore explicit here: the fingerprint is
//! `HASH160`, not `SHA256d` (a wrong one makes the xprv unusable in hardware wallets), and a
//! child key is `(IL + parent) mod n`, refused when either side runs out of range.

use crate::{Error, Result};
use hmac::{Hmac, KeyInit, Mac};
use ripemd::Ripemd160;
use secp256k1::{PublicKey, Scalar, SecretKey};
use sha2::{Digest, Sha256, Sha512};
use std::ops::Deref;
use zeroize::{Zeroize, Zeroizing};

/// `xprv` prefix (mainnet).
pub const MAINNET_PRIVATE: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];
/// `xpub` prefix (mainnet).
pub const MAINNET_PUBLIC: [u8; 4] = [0x04, 0x88, 0xb2, 0x1e];
/// `tprv` prefix (testnet).
pub const TESTNET_PRIVATE: [u8; 4] = [0x04, 0x35, 0x83, 0x94];
/// `tpub` prefix (testnet).
pub const TESTNET_PUBLIC: [u8; 4] = [0x04, 0x35, 0x87, 0xcf];

/// Where a hardened index starts (bit 31).
pub const HARDENED_OFFSET: u32 = 0x8000_0000;

fn crypto_error(error: impl std::fmt::Display) -> Error {
    Error::Crypto(error.to_string())
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(first));
    out
}

/// `hash160` = `RIPEMD160(SHA256(data))`.
#[must_use]
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    out
}

/// Base58 with the four-byte double-SHA256 checksum — the encoding of every xprv/xpub/WIF
/// and of a P2PKH address.
#[must_use]
pub fn base58check(payload: &[u8]) -> String {
    let mut bytes = Zeroizing::new(Vec::with_capacity(payload.len() + 4));
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&double_sha256(payload)[..4]);
    bsv58::encode(bytes.as_slice())
}

fn base58check_decode(text: &str) -> Result<Vec<u8>> {
    bsv58::decode_full(text, true)
        .map_err(|error| Error::invalid(format!("not base58check: {error:?}")))
}

/// A P2PKH address: `base58check(prefix ‖ hash160(pubkey))`.
#[must_use]
pub fn p2pkh_address(prefix: u8, key_hash: &[u8; 20]) -> String {
    let mut payload = [0u8; 21];
    payload[0] = prefix;
    payload[1..].copy_from_slice(key_hash);
    base58check(&payload)
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Best-effort owner for a secp256k1 key; copies made elsewhere are not erased by this guard.
pub struct ErasingSecretKey(SecretKey);

impl ErasingSecretKey {
    pub(crate) fn new(key: SecretKey) -> Self {
        Self(key)
    }
}

impl Deref for ErasingSecretKey {
    type Target = SecretKey;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ErasingSecretKey {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

/// An extended key, private or public, as its 78-byte payload.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtendedKey(pub [u8; 78]);

impl Drop for ExtendedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for ExtendedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the payload — a private one is the wallet's master secret.
        write!(f, "ExtendedKey({} bytes)", 78)
    }
}

impl ExtendedKey {
    /// Master key from a BIP-32 seed (`HMAC-SHA512("Bitcoin seed", seed)`).
    ///
    /// # Errors
    /// A seed outside 128…512 bit, or one whose left half is not a valid scalar.
    pub fn from_seed(seed: &[u8], private_version: [u8; 4]) -> Result<Self> {
        if seed.len() < 16 || seed.len() > 64 {
            return Err(Error::invalid(
                "a BIP-32 seed is between 128 and 512 bit long",
            ));
        }
        let i = Zeroizing::new(hmac_sha512(b"Bitcoin seed", seed));
        let (left, right) = i.split_at(32);
        let mut private = Zeroizing::new([0u8; 32]);
        private.copy_from_slice(left);
        let _validated = ErasingSecretKey::new(
            SecretKey::from_secret_bytes(*private)
                .map_err(|_| Error::Crypto("the seed does not yield a valid key".to_string()))?,
        );

        let mut raw = [0u8; 78];
        raw[0..4].copy_from_slice(&private_version);
        raw[4] = 0;
        // 5..9 fingerprint and 9..13 child number stay zero for a master key.
        raw[13..45].copy_from_slice(right);
        raw[45] = 0;
        raw[46..78].copy_from_slice(&*private);
        Ok(Self(raw))
    }

    /// `true` when the key-data field holds a private key (`0x00 ‖ key`).
    #[must_use]
    pub fn is_private(&self) -> bool {
        self.0[45] == 0
    }

    #[must_use]
    pub fn depth(&self) -> u8 {
        self.0[4]
    }

    /// The key data without its `0x00` marker: 32 bytes private, 33 bytes public.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        if self.is_private() {
            &self.0[46..78]
        } else {
            &self.0[45..78]
        }
    }

    /// The compressed public key belonging to this extended key.
    pub fn public_key(&self) -> Result<[u8; 33]> {
        if self.is_private() {
            let secret = self.secret_key()?;
            Ok(PublicKey::from_secret_key(&secret.0).serialize())
        } else {
            let mut bytes = [0u8; 33];
            bytes.copy_from_slice(&self.0[45..78]);
            Ok(bytes)
        }
    }

    fn secret_key(&self) -> Result<ErasingSecretKey> {
        if !self.is_private() {
            return Err(Error::invalid(
                "this extended key is public — it has no private part",
            ));
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(&self.0[46..78]);
        SecretKey::from_secret_bytes(*bytes)
            .map(ErasingSecretKey::new)
            .map_err(crypto_error)
    }

    /// One BIP-32 step (`CKDpriv`).
    ///
    /// # Errors
    /// On a public key (private derivation only), on `IL >= n`, and on a child key of zero —
    /// the two cases BIP-32 says to skip to the next index.
    pub fn derive_child(&self, index: u32) -> Result<Self> {
        let parent = self.secret_key()?;
        let parent_public = PublicKey::from_secret_key(&parent.0).serialize();

        let mut data = Zeroizing::new(Vec::with_capacity(37));
        if index >= HARDENED_OFFSET {
            data.push(0);
            let parent_bytes = Zeroizing::new(parent.0.to_secret_bytes());
            data.extend_from_slice(&*parent_bytes);
        } else {
            data.extend_from_slice(&parent_public);
        }
        data.extend_from_slice(&index.to_be_bytes());

        let i = Zeroizing::new(hmac_sha512(&self.0[13..45], &data));
        let (left, right) = i.split_at(32);
        let mut tweak_bytes = Zeroizing::new([0u8; 32]);
        tweak_bytes.copy_from_slice(left);
        let tweak = Scalar::from_be_bytes(*tweak_bytes)
            .map_err(|_| Error::Crypto("IL is not below the curve order".to_string()))?;
        let child = parent
            .0
            .add_tweak(&tweak)
            .map(ErasingSecretKey::new)
            .map_err(|_| Error::Crypto("the child key is invalid (zero)".to_string()))?;

        let depth = self
            .0
            .get(4)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| Error::invalid("the depth of 255 cannot be extended"))?;

        let mut raw = [0u8; 78];
        raw[0..4].copy_from_slice(&self.0[0..4]);
        raw[4] = depth;
        raw[5..9].copy_from_slice(&hash160(&parent_public)[..4]);
        raw[9..13].copy_from_slice(&index.to_be_bytes());
        raw[13..45].copy_from_slice(right);
        raw[45] = 0;
        let child_bytes = Zeroizing::new(child.0.to_secret_bytes());
        raw[46..78].copy_from_slice(&*child_bytes);
        Ok(Self(raw))
    }

    /// One BIP-32 step from a **public** key (`CKDpub`).
    ///
    /// This is what makes an `xpub`/`tpub` useful for verification: a chain that was handed the
    /// public profile key can still walk `<profile>/<index>` and check the address of a slot
    /// without ever seeing a private key. A hardened step is impossible here — that is BIP-32, not
    /// a policy of this crate — so it is refused instead of quietly deriving a different key.
    ///
    /// # Errors
    /// On a private key (use [`Self::derive_child`]), on a hardened index, on `IL >= n`, and on a
    /// child point at infinity.
    pub fn derive_child_public(&self, index: u32) -> Result<Self> {
        if self.is_private() {
            return Err(Error::invalid(
                "this extended key is private — use derive_child (CKDpriv)",
            ));
        }
        if index >= HARDENED_OFFSET {
            return Err(Error::invalid(
                "a hardened index cannot be derived from a public key (CKDpub is non-hardened only)",
            ));
        }

        let parent_public = self.public_key()?;
        let mut data = Vec::with_capacity(37);
        data.extend_from_slice(&parent_public);
        data.extend_from_slice(&index.to_be_bytes());

        let i = hmac_sha512(&self.0[13..45], &data);
        let (left, right) = i.split_at(32);
        let mut tweak_bytes = [0u8; 32];
        tweak_bytes.copy_from_slice(left);
        let tweak = Scalar::from_be_bytes(tweak_bytes)
            .map_err(|_| Error::Crypto("IL is not below the curve order".to_string()))?;
        let parent_point = PublicKey::from_slice(&parent_public).map_err(crypto_error)?;
        let child = parent_point.add_exp_tweak(&tweak).map_err(|_| {
            Error::Crypto("the child key is invalid (point at infinity)".to_string())
        })?;

        let depth = self
            .0
            .get(4)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| Error::invalid("the depth of 255 cannot be extended"))?;

        let mut raw = [0u8; 78];
        raw[0..4].copy_from_slice(&self.0[0..4]);
        raw[4] = depth;
        raw[5..9].copy_from_slice(&hash160(&parent_public)[..4]);
        raw[9..13].copy_from_slice(&index.to_be_bytes());
        raw[13..45].copy_from_slice(right);
        raw[45..78].copy_from_slice(&child.serialize());
        Ok(Self(raw))
    }

    /// The public form ("neuter"): public version bytes, public key data, same chain code.
    ///
    /// # Errors
    /// When the key is not private or the public version cannot be chosen.
    pub fn neuter(&self, public_version: [u8; 4]) -> Result<Self> {
        let public_key = self.public_key()?;
        let mut raw = [0u8; 78];
        raw[..45].copy_from_slice(&self.0[..45]);
        raw[0..4].copy_from_slice(&public_version);
        raw[45..78].copy_from_slice(&public_key);
        Ok(Self(raw))
    }

    /// Base58check form — `xprv…`, `xpub…`, `tprv…`, `tpub…`.
    #[must_use]
    pub fn encode(&self) -> String {
        base58check(&self.0)
    }

    /// Parses a base58check extended key.
    ///
    /// # Errors
    /// On bad characters, a bad checksum, or a payload that is not 78 bytes.
    pub fn decode(text: &str) -> Result<Self> {
        let payload = Zeroizing::new(base58check_decode(text.trim())?);
        let raw: [u8; 78] = payload
            .as_slice()
            .try_into()
            .map_err(|_| Error::invalid("an extended key payload is 78 bytes"))?;
        // Key data is either `0x00 ‖ 32` or a compressed point — everything else is garbage.
        let well_formed = raw[45] == 0 || raw[45] == 0x02 || raw[45] == 0x03;
        if !well_formed {
            return Err(Error::invalid(
                "the key data of this extended key is malformed",
            ));
        }
        Ok(Self(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_SEED: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    #[test]
    fn base58check_round_trips_and_rejects_a_broken_checksum() {
        let key = ExtendedKey::from_seed(&VECTOR_SEED, MAINNET_PRIVATE).unwrap();
        let encoded = key.encode();
        assert_eq!(ExtendedKey::decode(&encoded).unwrap(), key);

        let mut broken = encoded.clone().into_bytes();
        let last = broken.len() - 1;
        broken[last] = if broken[last] == b'a' { b'b' } else { b'a' };
        assert!(ExtendedKey::decode(std::str::from_utf8(&broken).unwrap()).is_err());
    }

    #[test]
    fn the_payload_layout_is_what_bip32_says() {
        let key = ExtendedKey::from_seed(&VECTOR_SEED, MAINNET_PRIVATE).unwrap();
        assert_eq!(&key.0[0..4], &MAINNET_PRIVATE);
        assert_eq!(key.0[4], 0, "a master key is at depth 0");
        assert_eq!(&key.0[5..13], &[0u8; 8], "no parent, no child number");
        assert_eq!(key.0[45], 0, "private key data is marked by a leading zero");
        assert!(key.is_private());
        assert_eq!(key.key().len(), 32);
    }

    #[test]
    fn a_child_carries_the_parents_hash160_and_its_own_index() {
        let master = ExtendedKey::from_seed(&VECTOR_SEED, MAINNET_PRIVATE).unwrap();
        let child = master.derive_child(HARDENED_OFFSET).unwrap();

        let parent_public = master.public_key().unwrap();
        assert_eq!(&child.0[5..9], &hash160(&parent_public)[..4]);
        assert_eq!(&child.0[9..13], &HARDENED_OFFSET.to_be_bytes());
        assert_eq!(child.depth(), 1);
        assert_eq!(
            &child.0[0..4],
            &MAINNET_PRIVATE,
            "the version never changes"
        );
    }

    #[test]
    fn a_public_key_cannot_derive() {
        let master = ExtendedKey::from_seed(&VECTOR_SEED, MAINNET_PRIVATE).unwrap();
        let public = master.neuter(MAINNET_PUBLIC).unwrap();
        assert!(!public.is_private());
        assert_eq!(public.key().len(), 33);
        assert!(public.derive_child(0).is_err());
    }

    /// BIP-32 test vector 2: the seed and two of its published `xpub`s.
    const VECTOR2_SEED: [u8; 64] = [
        0xff, 0xfc, 0xf9, 0xf6, 0xf3, 0xf0, 0xed, 0xea, 0xe7, 0xe4, 0xe1, 0xde, 0xdb, 0xd8, 0xd5,
        0xd2, 0xcf, 0xcc, 0xc9, 0xc6, 0xc3, 0xc0, 0xbd, 0xba, 0xb7, 0xb4, 0xb1, 0xae, 0xab, 0xa8,
        0xa5, 0xa2, 0x9f, 0x9c, 0x99, 0x96, 0x93, 0x90, 0x8d, 0x8a, 0x87, 0x84, 0x81, 0x7e, 0x7b,
        0x78, 0x75, 0x72, 0x6f, 0x6c, 0x69, 0x66, 0x63, 0x60, 0x5d, 0x5a, 0x57, 0x54, 0x51, 0x4e,
        0x4b, 0x48, 0x45, 0x42,
    ];
    const VECTOR2_MASTER_XPUB: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
    const VECTOR2_CHILD0_XPUB: &str = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";

    #[test]
    fn a_public_key_walks_the_same_path_as_the_private_one() {
        let master = ExtendedKey::from_seed(&VECTOR2_SEED, MAINNET_PRIVATE).unwrap();
        let master_public = master.neuter(MAINNET_PUBLIC).unwrap();
        assert_eq!(master_public.encode(), VECTOR2_MASTER_XPUB);

        // The published vector — external ground truth, not this crate's own arithmetic.
        let from_public = master_public.derive_child_public(0).unwrap();
        assert_eq!(from_public.encode(), VECTOR2_CHILD0_XPUB);
        // …and it must be exactly what the private derivation calls the same child.
        assert_eq!(
            from_public,
            master
                .derive_child(0)
                .unwrap()
                .neuter(MAINNET_PUBLIC)
                .unwrap()
        );

        // Two steps also agree (the chain code has to travel in both).
        let deeper_public = from_public.derive_child_public(1).unwrap();
        let deeper_private = master
            .derive_child(0)
            .unwrap()
            .derive_child(1)
            .unwrap()
            .neuter(MAINNET_PUBLIC)
            .unwrap();
        assert_eq!(deeper_public, deeper_private);
    }

    #[test]
    fn public_derivation_refuses_hardened_steps_and_private_keys() {
        let master = ExtendedKey::from_seed(&VECTOR2_SEED, MAINNET_PRIVATE).unwrap();
        let public = master.neuter(MAINNET_PUBLIC).unwrap();
        assert!(public.derive_child_public(HARDENED_OFFSET).is_err());
        assert!(master.derive_child_public(0).is_err());
    }

    #[test]
    fn a_p2pkh_address_starts_with_the_expected_prefix() {
        let key_hash = hash160(&[0x02; 33]);
        assert!(p2pkh_address(0x00, &key_hash).starts_with('1'));
        assert!(p2pkh_address(0x6f, &key_hash).starts_with(['m', 'n']));
    }

    #[test]
    fn a_seed_outside_the_allowed_range_is_refused() {
        assert!(ExtendedKey::from_seed(&[0u8; 15], MAINNET_PRIVATE).is_err());
        assert!(ExtendedKey::from_seed(&[0u8; 65], MAINNET_PRIVATE).is_err());
        assert!(ExtendedKey::from_seed(&[0u8; 16], MAINNET_PRIVATE).is_ok());
    }
}
