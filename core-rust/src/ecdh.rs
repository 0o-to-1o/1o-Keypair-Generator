//! BRC-42 (BKDS) key derivation — the "payment key" next to the BIP-32 one.
//!
//! Where BIP-32 walks a *path*, BRC-42 derives from a **shared secret plus an invoice
//! string**. Two parties reach the same child key from different inputs:
//!
//! ```text
//! sender:    shared = ECDH(sender_priv, recipient_pub)
//!            child_pub    = recipient_pub + HMAC(shared, invoice)·G
//! recipient: shared = ECDH(recipient_priv, sender_pub)      (same 33-byte point)
//!            child_priv   = (recipient_priv + HMAC(shared, invoice)) mod n
//! ```
//!
//! Three details decide whether the result matches the ecosystem, and all three are pinned
//! by the official test vectors at the bottom of this file:
//!
//! 1. the HMAC **key** is the 33-byte *compressed* shared point (`02/03 ‖ x`), never the
//!    x-coordinate alone and never `SHA256(point)`;
//! 2. the HMAC output is a **big-endian** scalar, reduced implicitly by `add_tweak`;
//! 3. the invoice is UTF-8, and for BRC-29 it is `2-3241645161d8-<prefix> <suffix>` — the
//!    space between prefix and suffix is part of the invoice.
//!
//! `TypescriptSV` and the paymail service implement the same three rules; this module exists
//! so a reviewer can read them without a wallet around them.

use crate::bip32::ErasingSecretKey;
use crate::bip32::p2pkh_address;
use crate::derive::{self, Network, hash160};
use crate::{Error, Result, bip39};
use hmac::{Hmac, KeyInit, Mac};
use secp256k1::ecdh::shared_secret_point;
use secp256k1::{PublicKey, Scalar, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// BRC-29 protocol ID: `2-3241645161d8-<prefix> <suffix>` is what paymail payments use.
pub const BRC29_PROTOCOL_ID: &str = "3241645161d8";

/// What the UI sends for an ECDH derivation.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EcdhRequest {
    pub mnemonic: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default = "crate::derive::root_path")]
    pub path: String,
    #[serde(default)]
    pub network: Network,
    /// The other party's master public key, compressed (66 hex) or uncompressed (130 hex).
    pub counterparty_public_key: String,
    #[serde(default = "default_security_level")]
    pub security_level: u8,
    #[serde(default = "default_protocol_id")]
    pub protocol_id: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub suffix: String,
    /// Optional segment 3 — a value nobody can re-derive (`prefix/suffix/<random>`). Empty = off.
    ///
    /// This is the *only* optional segment: a fourth, provider-only string cannot exist here,
    /// because both sides have to hash the **same** bytes (`with_extras` explains why).
    #[serde(default)]
    pub random: String,
    /// Defaults to the canonical BRC-29 form.
    #[serde(default)]
    pub invoice_format: InvoiceFormat,
}

fn default_security_level() -> u8 {
    2
}

fn default_protocol_id() -> String {
    BRC29_PROTOCOL_ID.to_string()
}

/// Everything an ECDH derivation produces.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EcdhDerived {
    /// The invoice string that was actually used — shown so the result is reproducible.
    pub invoice: String,
    /// 33-byte compressed shared point, hex. The HMAC key.
    pub shared_secret: String,
    /// `HMAC-SHA256(shared_secret, invoice)`, hex. The scalar that was added.
    pub tweak: String,
    /// Our identity key at `path` (xprv of a single key, as WIF).
    pub identity_wif: String,
    pub identity_public_key: String,
    /// P2PKH address of the identity key — the keypair the derivation card returns when its
    /// address path is this `path`.
    pub identity_address: String,
    /// The derived payment key.
    pub private_key_wif: String,
    pub public_key: String,
    pub address: String,
    /// The counterparty key as parsed, compressed hex — an uncompressed paste shows what was
    /// actually used.
    pub counterparty_public_key: String,
    /// P2PKH address of the counterparty key.
    pub counterparty_address: String,
    pub network: Network,
}

/// How many rows one suffix scan may produce.
///
/// 2 000 is the per-call ceiling the 0o recovery work settled on: a lost payment is recovered by
/// walking an index, and one card can name it in one request instead of ten. The cost is bounded —
/// the seed is hashed once and the shared secret is computed once (neither depends on the suffix),
/// so a row is a HMAC, a scalar addition and one point multiplication. Measured on the cap test
/// (`a_suffix_pattern_without_a_placeholder_counts`, 2 000 rows): 8.3 s in a debug build, 1.2 s in
/// release — the WASM card runs the release path.
pub const SCAN_MAX: u32 = 2_000;

/// Highest usable index: `2^31 − 1`.
///
/// A BIP32 child number is a u32 whose top bit is the hardened flag. The scan derives the nonce
/// slot `<nonceBasePath>/2/<index>`, so an index past this line is a *different* (hardened) key, not
/// a larger counter. Address derivation never uses hardened children — this is a hard ceiling.
pub const BIP32_MAX_INDEX: u32 = 0x7fff_ffff;

/// Where a suffix scan starts when the caller does not say.
fn default_suffix_template() -> String {
    // Our own convention: the 0o flows number their ECDH suffixes `[0]`, `[1]`, …
    "[{i}]".to_string()
}

fn default_count() -> u32 {
    10
}

/// A suffix scan: the same identity key, the same counterparty, one invoice per suffix.
///
/// This is the **recovery** direction of BRC-42. A payee who lost their list of suffixes only
/// needs the seed, their own identity path, the sender's public key and the invoice prefix — the
/// suffixes are an index, so they can be walked instead of remembered.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EcdhRangeRequest {
    pub mnemonic: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default = "crate::derive::root_path")]
    pub path: String,
    #[serde(default)]
    pub network: Network,
    /// The **other** party's public key — for a recovery that is the *sender*.
    pub counterparty_public_key: String,
    #[serde(default = "default_security_level")]
    pub security_level: u8,
    #[serde(default = "default_protocol_id")]
    pub protocol_id: String,
    #[serde(default)]
    pub prefix: String,
    /// Suffix pattern: `{i}` is replaced by the row index. A pattern without `{i}` gets one
    /// appended, so `""` yields `0`, `1`, … and `[` yields `[0`, `[1`, …
    #[serde(default = "default_suffix_template")]
    pub suffix_template: String,
    /// Same optional random segment as the single derivation — the suffix stays the index, so a
    /// row's nonce address is still `<nonceBasePath>/2/<index>`.
    #[serde(default)]
    pub random: String,
    #[serde(default)]
    pub from: u32,
    #[serde(default = "default_count")]
    pub count: u32,
    /// Defaults to the canonical BRC-29 form.
    #[serde(default)]
    pub invoice_format: InvoiceFormat,
    /// Identity PKI path the nonce branch hangs off: `<nonceBasePath>/2/<index>`.
    ///
    /// Empty = the identity path the scan already uses (`path`). The BRC-157 spelling
    /// (`pki/0'/3'`) is accepted and normalised. There is no separate nonce-profile default: the
    /// nonce branch belongs to the identity, then type index 2.
    #[serde(default)]
    pub nonce_base_path: String,
}

/// Type index reserved for ECDH suffix noncing only (both recipient and payer): `<pki_path>/2/<i>`.
pub const ECDH_SUFFIX_NONCE_TYPE_INDEX: u32 = 2;

/// One row of a scan — everything needed to recognise and to spend a payment.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EcdhAddressEntry {
    /// The number that was substituted for `{i}`.
    pub index: u32,
    /// The suffix as built — echoed so a row is reproducible without the template.
    pub suffix: String,
    pub invoice: String,
    /// Address of the nonce key at `<nonceBasePath>/2/<index>` — the **input** side of the row.
    pub nonce_address: String,
    pub address: String,
    pub public_key: String,
    pub private_key_wif: String,
}

/// The whole scan.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EcdhRangeAddresses {
    /// The prefix every row shares — shown once instead of per row.
    pub prefix: String,
    pub suffix_template: String,
    pub protocol_id: String,
    pub security_level: u8,
    /// The base path the nonce addresses came from — echoed so a row can be re-checked.
    pub nonce_base_path: String,
    /// Our identity key at `path`; the same in every row, so it is stated once.
    pub identity_public_key: String,
    pub counterparty_public_key: String,
    pub entries: Vec<EcdhAddressEntry>,
    /// How many rows were asked for before the cap.
    pub total: u32,
    pub limit: u32,
}

/// Which invoice string is hashed — the one part of a BRC-42 derivation that is **convention**,
/// not arithmetic.
///
/// Two conventions are in use: the canonical BRC-29/BRC-43 form (`2-3241645161d8-<prefix> <suffix>`)
/// and the plain `<prefix>/<suffix>` string the 0o wallet and paymail service hash. They derive
/// *different* addresses from the same inputs, so the choice has to be explicit on screen instead
/// of assumed.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InvoiceFormat {
    /// `2-<level>-<protocol>-<prefix> <suffix>`
    #[default]
    Brc29,
    /// `<prefix>/<suffix>` — the suffix may carry its own slashes (`7/[0]`).
    Raw,
}

/// `2-<protocol>-<prefix> <suffix>` (BRC-43 format, BRC-29 values).
///
/// An empty prefix or suffix is left out, so `prefix="", suffix="abc"` gives
/// `2-3241645161d8-abc` instead of a trailing space.
pub fn compose_invoice(
    security_level: u8,
    protocol_id: &str,
    prefix: &str,
    suffix: &str,
) -> Result<String> {
    let protocol = protocol_id.trim();
    if protocol.is_empty() {
        return Err(Error::invalid(
            "the protocol ID is empty — BRC-43 invoices look like `2-<protocol>-<keyID>`",
        ));
    }
    let key_id = [prefix.trim(), suffix.trim()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if key_id.is_empty() {
        return Err(Error::invalid(
            "give at least an invoice prefix or suffix — the key ID must not be empty",
        ));
    }
    Ok(format!("{security_level}-{protocol}-{key_id}"))
}

/// `<prefix>/<suffix>` — the invoice shape 0o hashes (`ecdhInvoice` in `TypescriptSV`, the
/// `0o-to-1o/…` strings in the paymail service). No wrapper, no space.
pub fn compose_raw_invoice(prefix: &str, suffix: &str) -> Result<String> {
    let prefix = prefix.trim();
    let suffix = suffix.trim();
    match (prefix.is_empty(), suffix.is_empty()) {
        (true, true) => Err(Error::invalid(
            "give at least an invoice prefix or suffix — the invoice must not be empty",
        )),
        (true, false) => Ok(suffix.to_string()),
        (false, true) => Ok(prefix.to_string()),
        (false, false) => Ok(format!("{prefix}/{suffix}")),
    }
}

/// Builds the invoice in the requested convention.
pub fn invoice_for(
    format: InvoiceFormat,
    security_level: u8,
    protocol_id: &str,
    prefix: &str,
    suffix: &str,
) -> Result<String> {
    match format {
        InvoiceFormat::Brc29 => compose_invoice(security_level, protocol_id, prefix, suffix),
        InvoiceFormat::Raw => compose_raw_invoice(prefix, suffix),
    }
}

/// Appends the **optional** random segment to the finished base invoice:
///
/// ```text
/// prefix/suffix                  random empty — byte-identical to before
/// prefix/suffix/<random>         segment 3
/// ```
///
/// The order is the axis from the panel: on the left, recomputable from the seed (prefix as a
/// public string, suffix as deterministic-private), on the right private, but without the value
/// lost. An empty (even whitespace-only) segment is dropped — “off” therefore produces exactly
/// the string of the previous version, no extra byte.
///
/// **Why there is no fourth segment known only to the provider:** the tweak is
/// `HMAC(shared_secret, invoice)`. The payer forms the shared secret as
/// `payer_priv · receiver_pub`, the recipient as `receiver_priv · payer_pub` — the **only
/// shared** input is the invoice text. A value that only one side knows would never enter both
/// HMACs and would yield two different addresses. If a secret is to protect ownership, it has
/// to go outside the invoice into the key (then its holder keeps a piece of the output key —
/// custody) or into the card (passphrase / device key, `o1:aes-gcm:`).
///
/// The **suffix stays untouched**: in the scan arithmetic it may remain the plain index,
/// otherwise there would be no nonce address left there (`suffix_is_index`).
pub fn with_extras(invoice: String, random: &str) -> String {
    let random = random.trim();
    if random.is_empty() {
        invoice
    } else {
        format!("{invoice}/{random}")
    }
}

/// The 33-byte compressed shared point, as BRC-42 specifies it.
pub fn shared_secret(counterparty: &PublicKey, our_private: &SecretKey) -> [u8; 33] {
    // `shared_secret_point` returns x‖y (64 bytes, no prefix); the parity byte comes from y.
    let xy = Zeroizing::new(shared_secret_point(counterparty, our_private));
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02 | (xy[63] & 1);
    compressed[1..].copy_from_slice(&xy[..32]);
    compressed
}

/// `HMAC-SHA256(shared_secret, invoice)`, as a curve scalar.
pub fn tweak(shared_secret: &[u8; 33], invoice: &str) -> Result<Scalar> {
    let mut mac = Hmac::<Sha256>::new_from_slice(shared_secret)
        .map_err(|error| Error::Crypto(format!("HMAC key rejected: {error}")))?;
    mac.update(invoice.as_bytes());
    let digest = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));

    Scalar::from_be_bytes(*digest).map_err(|_| {
        Error::Crypto(
            "the HMAC output is not a valid scalar (it is ≥ the curve order) — a different invoice or key will work"
                .to_string(),
        )
    })
}

/// Parses a public key in compressed (66 hex) or uncompressed (130 hex) form, with or
/// without a `0x` prefix.
pub fn parse_public_key(text: &str) -> Result<PublicKey> {
    let trimmed = text.trim();
    let cleaned = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = cleaned
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ':' | '-' | '_'))
        .collect();

    let bytes = hex::decode(&cleaned)
        .map_err(|error| Error::invalid(format!("the public key is not valid hex: {error}")))?;
    PublicKey::from_slice(&bytes).map_err(|error| {
        Error::invalid(format!(
            "that is not a secp256k1 public key ({} bytes): {error}",
            bytes.len()
        ))
    })
}

/// Recipient side: `(our_private + tweak) mod n`.
pub fn child_private_from(
    our_private: &SecretKey,
    counterparty: &PublicKey,
    invoice: &str,
) -> Result<ErasingSecretKey> {
    let shared = Zeroizing::new(shared_secret(counterparty, our_private));
    let scalar = tweak(&shared, invoice)?;
    our_private
        .add_tweak(&scalar)
        .map(ErasingSecretKey::new)
        .map_err(|error| Error::Crypto(format!("adding the tweak failed: {error}")))
}

/// Sender side: `counterparty_public + tweak·G`.
pub fn child_public_from(
    our_private: &SecretKey,
    counterparty: &PublicKey,
    invoice: &str,
) -> Result<PublicKey> {
    let shared = Zeroizing::new(shared_secret(counterparty, our_private));
    let scalar = tweak(&shared, invoice)?;
    counterparty
        .add_exp_tweak(&scalar)
        .map_err(|error| Error::Crypto(format!("adding the tweak failed: {error}")))
}

/// `hash160(pubkey)` → base58check P2PKH. The one place the three addresses of the card come
/// from, so a public key and its address can never disagree.
fn address_for(key: &PublicKey, network: Network) -> String {
    p2pkh_address(network.address_prefix(), &hash160(&key.serialize()))
}

/// Full derivation for the UI: our identity key at `path`, the counterparty's public key,
/// and the invoice built from level/protocol/prefix/suffix plus the optional random segment.
pub fn derive(request: &EcdhRequest) -> Result<EcdhDerived> {
    let invoice = with_extras(
        invoice_for(
            request.invoice_format,
            request.security_level,
            &request.protocol_id,
            &request.prefix,
            &request.suffix,
        )?,
        &request.random,
    );
    let counterparty = parse_public_key(&request.counterparty_public_key)?;

    // The identity key is the same BIP-32 key the other card shows — no second derivation
    // path, so "the key at m/1'/1'" means the same thing in both cards.
    let identity = derive::derive_identity_secret(
        &request.mnemonic,
        &request.passphrase,
        &request.path,
        request.network,
    )?;
    let identity_public = PublicKey::from_secret_key(&identity);

    let shared = Zeroizing::new(shared_secret(&counterparty, &identity));
    let scalar = tweak(&shared, &invoice)?;

    let child_private = identity
        .add_tweak(&scalar)
        .map(ErasingSecretKey::new)
        .map_err(|error| Error::Crypto(format!("adding the tweak failed: {error}")))?;
    // Recipient side: the child *public* key is our own identity key plus `tweak·G`.
    // (The counterparty reaches the same point as `our_public + tweak·G` — that is the
    // sender formula, and `both_sides_derive_the_same_keypair` pins the two together.)
    let child_public = identity_public
        .add_exp_tweak(&scalar)
        .map_err(|error| Error::Crypto(format!("adding the tweak failed: {error}")))?;

    // Scalar addition and point addition must agree — a library regression would show here,
    // not as an unspendable address later.
    let derived_public = PublicKey::from_secret_key(&child_private);
    if derived_public != child_public {
        return Err(Error::Crypto(
            "internal inconsistency: the derived private key does not match the derived public key"
                .to_string(),
        ));
    }

    let address = address_for(&child_public, request.network);
    let tweak_bytes = Zeroizing::new(scalar.to_be_bytes());

    Ok(EcdhDerived {
        invoice,
        shared_secret: hex::encode(shared.as_slice()),
        tweak: hex::encode(tweak_bytes.as_slice()),
        identity_wif: derive::wif_for(&identity, request.network)?,
        identity_public_key: hex::encode(identity_public.serialize()),
        identity_address: address_for(&identity_public, request.network),
        private_key_wif: derive::wif_for(&child_private, request.network)?,
        public_key: hex::encode(child_public.serialize()),
        address,
        counterparty_public_key: hex::encode(counterparty.serialize()),
        counterparty_address: address_for(&counterparty, request.network),
        network: request.network,
    })
}

/// A whole suffix scan on **one** identity key.
///
/// Identical arithmetic to [`derive`], only the invoice changes per row — the seed is hashed once
/// (PBKDF2 is the expensive part) and the shared secret is computed once, because neither depends
/// on the suffix.
pub fn derive_range(request: &EcdhRangeRequest) -> Result<EcdhRangeAddresses> {
    let limit = request.count.clamp(1, SCAN_MAX);
    // The index is a BIP32 child number, not a free counter: past 2^31−1 it would be hardened.
    let last = request.from.saturating_add(limit.saturating_sub(1));
    if last > BIP32_MAX_INDEX {
        return Err(Error::invalid(format!(
            "index {last} is outside the non-hardened BIP32 range (0…{BIP32_MAX_INDEX}) — \
             address derivation never uses hardened children"
        )));
    }
    let template = suffix_template(&request.suffix_template);
    let counterparty = parse_public_key(&request.counterparty_public_key)?;

    let seed = Zeroizing::new(bip39::mnemonic_to_seed(
        &request.mnemonic,
        &request.passphrase,
    )?);
    let identity = derive::identity_secret_from_seed(&seed[..], &request.path, request.network)?;
    let identity_public = PublicKey::from_secret_key(&identity);
    let shared = Zeroizing::new(shared_secret(&counterparty, &identity));
    // The nonce branch hangs off the identity's PKI path; omitted means `path` itself.
    let configured_nonce_base = request.nonce_base_path.trim();
    let pki_path = if configured_nonce_base.is_empty() {
        request.path.trim()
    } else {
        configured_nonce_base
    };
    let nonce_base = derive::normalize_path(pki_path)?
        .trim_end_matches('/')
        .to_string();

    let mut entries = Vec::with_capacity(limit as usize);
    for offset in 0..limit {
        let index = request.from.saturating_add(offset);
        let suffix = template.replace("{i}", &index.to_string());
        let invoice = with_extras(
            invoice_for(
                request.invoice_format,
                request.security_level,
                &request.protocol_id,
                &request.prefix,
                &suffix,
            )?,
            &request.random,
        );
        let scalar = tweak(&shared, &invoice)?;
        let child_private = identity
            .add_tweak(&scalar)
            .map(ErasingSecretKey::new)
            .map_err(|error| Error::Crypto(format!("adding the tweak failed: {error}")))?;
        let child_public = PublicKey::from_secret_key(&child_private);

        // The input side of the row: the key that sits in the nonce slot for this index. Derived
        // from the same seed, one hardened child — no invoice, no counterparty involved.
        //
        // Only meaningful while the suffix **is** the index. A pattern like `7/[{i}]` (posts,
        // profiles, match ids) names no nonce slot, so the row says nothing rather than showing an
        // address that belongs to a different idea.
        let nonce_address = if suffix_is_index(&suffix, index) {
            derive::derive_from_seed(
                &seed[..],
                &format!("{nonce_base}/{}/{}", ECDH_SUFFIX_NONCE_TYPE_INDEX, index),
                request.network,
            )?
            .address
        } else {
            String::new()
        };

        entries.push(EcdhAddressEntry {
            index,
            suffix,
            invoice,
            nonce_address,
            address: address_for(&child_public, request.network),
            public_key: hex::encode(child_public.serialize()),
            private_key_wif: derive::wif_for(&child_private, request.network)?,
        });
    }

    Ok(EcdhRangeAddresses {
        prefix: request.prefix.trim().to_string(),
        suffix_template: template,
        protocol_id: request.protocol_id.trim().to_string(),
        security_level: request.security_level,
        nonce_base_path: nonce_base,
        identity_public_key: hex::encode(identity_public.serialize()),
        counterparty_public_key: hex::encode(counterparty.serialize()),
        entries,
        total: request.count,
        limit,
    })
}

/// `{i}` is the placeholder; a pattern without one gets it appended, so a user who types `0-` is
/// not punished for the missing braces and a bare `[` still produces something deriveable.
fn suffix_template(template: &str) -> String {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return default_suffix_template();
    }
    if trimmed.contains("{i}") {
        trimmed.to_string()
    } else {
        format!("{trimmed}{{i}}")
    }
}

/// `true` when the suffix carries nothing but the index — `7`, `[7]`, ` 7 `. Only then is the
/// suffix the nonce itself, and only then does a "nonce address" (`<base>/<index>`) exist.
fn suffix_is_index(suffix: &str, index: u32) -> bool {
    let bare = suffix.trim().trim_start_matches('[').trim_end_matches(']');
    bare == index.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official BRC-42 test vectors, "For Testing Private Key Derivation".
    const PRIVATE_VECTORS: [(&str, &str, &str, &str); 5] = [
        (
            "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1",
            "6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede",
            "f3WCaUmnN9U=",
            "761656715bbfa172f8f9f58f5af95d9d0dfd69014cfdcacc9a245a10ff8893ef",
        ),
        (
            "027775fa43959548497eb510541ac34b01d5ee9ea768de74244a4a25f7b60fae8d",
            "cab2500e206f31bc18a8af9d6f44f0b9a208c32d5cca2b22acfe9d1a213b2f36",
            "2Ska++APzEc=",
            "09f2b48bd75f4da6429ac70b5dce863d5ed2b350b6f2119af5626914bdb7c276",
        ),
        (
            "0338d2e0d12ba645578b0955026ee7554889ae4c530bd7a3b6f688233d763e169f",
            "7a66d0896f2c4c2c9ac55670c71a9bc1bdbdfb4e8786ee5137cea1d0a05b6f20",
            "cN/yQ7+k7pg=",
            "7114cd9afd1eade02f76703cc976c241246a2f26f5c4b7a3a0150ecc745da9f0",
        ),
        (
            "02830212a32a47e68b98d477000bde08cb916f4d44ef49d47ccd4918d9aaabe9c8",
            "6e8c3da5f2fb0306a88d6bcd427cbfba0b9c7f4c930c43122a973d620ffa3036",
            "m2/QAsmwaA4=",
            "f1d6fb05da1225feeddd1cf4100128afe09c3c1aadbffbd5c8bd10d329ef8f40",
        ),
        (
            "03f20a7e71c4b276753969e8b7e8b67e2dbafc3958d66ecba98dedc60a6615336d",
            "e9d174eff5708a0a41b32624f9b9cc97ef08f8931ed188ee58d5390cad2bf68e",
            "jgpUIjWFlVQ=",
            "c5677c533f17c30f79a40744b18085632b262c0c13d87f3848c385f1389f79a6",
        ),
    ];

    /// Official BRC-42 test vectors, "For Testing Public Key Derivation".
    const PUBLIC_VECTORS: [(&str, &str, &str, &str); 5] = [
        (
            "583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c",
            "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc",
            "IBioA4D/OaE=",
            "03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f",
        ),
        (
            "2c378b43d887d72200639890c11d79e8f22728d032a5733ba3d7be623d1bb118",
            "039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f",
            "PWYuo9PDKvI=",
            "0398cdf4b56a3b2e106224ff3be5253afd5b72de735d647831be51c713c9077848",
        ),
        (
            "d5a5f70b373ce164998dff7ecd93260d7e80356d3d10abf928fb267f0a6c7be6",
            "02745623f4e5de046b6ab59ce837efa1a959a8f28286ce9154a4781ec033b85029",
            "X9pnS+bByrM=",
            "0273eec9380c1a11c5a905e86c2d036e70cbefd8991d9a0cfca671f5e0bbea4a3c",
        ),
        (
            "46cd68165fd5d12d2d6519b02feb3f4d9c083109de1bfaa2b5c4836ba717523c",
            "031e18bb0bbd3162b886007c55214c3c952bb2ae6c33dd06f57d891a60976003b1",
            "+ktmYRHv3uQ=",
            "034c5c6bf2e52e8de8b2eb75883090ed7d1db234270907f1b0d1c2de1ddee5005d",
        ),
        (
            "7c98b8abd7967485cfb7437f9c56dd1e48ceb21a4085b8cdeb2a647f62012db4",
            "03c8885f1e1ab4facd0f3272bb7a48b003d2e608e1619fb38b8be69336ab828f37",
            "PPfDTTcl1ao=",
            "03304b41cfa726096ffd9d8907fe0835f888869eda9653bca34eb7bcab870d3779",
        ),
    ];

    fn secret(hex_key: &str) -> SecretKey {
        let bytes: [u8; 32] = hex::decode(hex_key).unwrap().try_into().unwrap();
        SecretKey::from_secret_bytes(bytes).unwrap()
    }

    fn public(hex_key: &str) -> PublicKey {
        PublicKey::from_slice(&hex::decode(hex_key).unwrap()).unwrap()
    }

    #[test]
    fn private_derivation_matches_the_official_vectors() {
        for (sender_public, recipient_private, invoice, expected) in PRIVATE_VECTORS {
            let child =
                child_private_from(&secret(recipient_private), &public(sender_public), invoice)
                    .unwrap();
            assert_eq!(
                hex::encode(child.to_secret_bytes()),
                expected,
                "invoice {invoice}"
            );
        }
    }

    #[test]
    fn public_derivation_matches_the_official_vectors() {
        for (sender_private, recipient_public, invoice, expected) in PUBLIC_VECTORS {
            let child =
                child_public_from(&secret(sender_private), &public(recipient_public), invoice)
                    .unwrap();
            assert_eq!(
                hex::encode(child.serialize()),
                expected,
                "invoice {invoice}"
            );
        }
    }

    /// The point of the standard: the two sides land on the same keypair.
    #[test]
    fn both_sides_derive_the_same_keypair() {
        let sender = secret("583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c");
        let recipient = secret("6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede");
        let invoice = "2-3241645161d8-prefix suffix";

        let sender_public = PublicKey::from_secret_key(&sender);
        let recipient_public = PublicKey::from_secret_key(&recipient);

        let child_private = child_private_from(&recipient, &sender_public, invoice).unwrap();
        let child_public = child_public_from(&sender, &recipient_public, invoice).unwrap();

        assert_eq!(PublicKey::from_secret_key(&child_private), child_public);
    }

    /// The 33-byte compressed point is the HMAC key. x-only or hashed variants derive a
    /// *different* key, which is exactly the bug this project fixes elsewhere.
    #[test]
    fn the_shared_secret_is_the_compressed_point() {
        let sender = secret("583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c");
        let recipient_public =
            public("02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc");

        let shared = shared_secret(&recipient_public, &sender);
        assert_eq!(shared.len(), 33);
        assert!(
            shared[0] == 0x02 || shared[0] == 0x03,
            "parity byte missing"
        );

        // Using only x (32 bytes) must NOT reproduce the official vector.
        let mut mac = Hmac::<Sha256>::new_from_slice(&shared[1..]).unwrap();
        mac.update(b"IBioA4D/OaE=");
        let digest = mac.finalize().into_bytes();
        let x_only_scalar = Scalar::from_be_bytes(digest.into()).unwrap();
        let x_only_child = recipient_public.add_exp_tweak(&x_only_scalar).unwrap();
        assert_ne!(
            hex::encode(x_only_child.serialize()),
            "03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f"
        );
    }

    #[test]
    fn the_invoice_follows_brc29_shape() {
        assert_eq!(
            compose_invoice(2, BRC29_PROTOCOL_ID, "abc", "0").unwrap(),
            "2-3241645161d8-abc 0"
        );
        // An empty half does not leave a dangling space.
        assert_eq!(
            compose_invoice(2, BRC29_PROTOCOL_ID, "", "0").unwrap(),
            "2-3241645161d8-0"
        );
        assert_eq!(
            compose_invoice(1, "my protocol", "pre", "").unwrap(),
            "1-my protocol-pre"
        );
        assert!(compose_invoice(2, "  ", "a", "b").is_err());
        assert!(compose_invoice(2, "p", "", "").is_err());
    }

    #[test]
    fn public_keys_are_accepted_with_and_without_decoration() {
        let compressed = "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1";
        assert_eq!(
            parse_public_key(compressed).unwrap(),
            parse_public_key(&format!("0x{compressed}")).unwrap()
        );
        // Uncompressed form of the same point is a different encoding, not a different key.
        let bytes = parse_public_key(compressed)
            .unwrap()
            .serialize_uncompressed();
        assert_eq!(
            parse_public_key(&hex::encode(bytes)).unwrap(),
            parse_public_key(compressed).unwrap()
        );
        assert!(parse_public_key("nonsense").is_err());
        assert!(parse_public_key("02").is_err());
    }

    /// End-to-end through the same inputs the UI sends.
    #[test]
    fn derive_uses_the_identity_key_at_the_given_path() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let base = EcdhRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/".to_string(),
            network: Network::Mainnet,
            counterparty_public_key:
                "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc".to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            invoice_format: InvoiceFormat::Brc29,
            prefix: "prefix".to_string(),
            suffix: "0".to_string(),
            random: String::new(),
        };

        let at_root = derive(&base).unwrap();
        assert_eq!(at_root.invoice, "2-3241645161d8-prefix 0");
        assert_eq!(at_root.shared_secret.len(), 66);
        assert_eq!(at_root.tweak.len(), 64);
        assert!(at_root.address.starts_with('1'));

        let deeper = derive(&EcdhRequest {
            path: "m/1'/1'".to_string(),
            ..base.clone()
        })
        .unwrap();
        // A different identity key must give a different payment key.
        assert_ne!(deeper.address, at_root.address);
        assert_ne!(deeper.shared_secret, at_root.shared_secret);

        // Same inputs, same result — the derivation has no hidden state.
        let again = derive(&base).unwrap();
        assert_eq!(again.address, at_root.address);
    }

    /// Every public key in the card comes with the address it controls — and the identity
    /// address is exactly what the derivation card shows for the same path.
    #[test]
    fn every_public_key_comes_with_its_p2pkh_address() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let counterparty = "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1";
        let request = EcdhRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            invoice_format: InvoiceFormat::Brc29,
            prefix: "abc".to_string(),
            suffix: "0".to_string(),
            random: String::new(),
        };

        let derived = derive(&request).unwrap();
        let identity = derive::derive(phrase, "", "m/1'/1'", Network::Mainnet).unwrap();

        // Identity: the keypair `derive` returns for the same path — one derivation, not two.
        assert_eq!(derived.identity_public_key, identity.public_key);
        assert_eq!(derived.identity_address, identity.address);
        // …and the values themselves, read off the derivation card for this phrase.
        assert_eq!(
            derived.identity_public_key,
            "03ab8ec969f11a8b862e56d13d37bdc8187e02e60d60525b09d24228d2e3bca7cf"
        );
        assert_eq!(
            derived.identity_address,
            "18XBBiPfa7Z3iWFfra2nEPgUM8QGYHZu32"
        );

        // Counterparty: echoed compressed, with the address it controls.
        assert_eq!(derived.counterparty_public_key, counterparty);
        assert_eq!(
            derived.counterparty_address,
            "1D6bDW36M5oS52VqYvrgQCqwnZFN5JUVog"
        );

        // Payment key: the address belongs to the public key next to it.
        assert_eq!(
            derived.address,
            address_for(&public(&derived.public_key), Network::Mainnet)
        );

        // Testnet swaps the prefix only — never the keys.
        let testnet = derive(&EcdhRequest {
            network: Network::Testnet,
            ..request
        })
        .unwrap();
        assert_eq!(testnet.identity_public_key, derived.identity_public_key);
        assert_eq!(
            testnet.counterparty_public_key,
            derived.counterparty_public_key
        );
        assert_eq!(
            testnet.identity_address,
            address_for(&public(&derived.identity_public_key), Network::Testnet)
        );
        assert!(
            testnet.identity_address.starts_with('m') || testnet.identity_address.starts_with('n'),
            "{}",
            testnet.identity_address
        );
    }

    /// The recovery promise: row 7 of a scan is byte for byte the single derivation of `[7]`.
    /// If these ever drift, a recovered address would differ from the one that was paid to.
    #[test]
    fn a_scan_row_is_the_single_derivation_of_its_suffix() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let counterparty = "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1";
        let single = derive(&EcdhRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            invoice_format: InvoiceFormat::Brc29,
            prefix: "0o-to-1o/subscription".to_string(),
            suffix: "[7]".to_string(),
            random: String::new(),
        })
        .unwrap();

        let scan = derive_range(&EcdhRangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            invoice_format: InvoiceFormat::Brc29,
            nonce_base_path: String::new(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix_template: "[{i}]".to_string(),
            random: String::new(),
            from: 7,
            count: 3,
        })
        .unwrap();

        assert_eq!(scan.entries.len(), 3);
        assert_eq!(scan.prefix, "0o-to-1o/subscription");
        assert_eq!(scan.nonce_base_path, "m/1'/1'");
        assert_eq!(scan.entries[0].index, 7);
        assert_eq!(scan.entries[0].suffix, "[7]");
        assert_eq!(scan.entries[0].invoice, single.invoice);
        assert_eq!(scan.entries[0].address, single.address);
        assert_eq!(scan.entries[0].public_key, single.public_key);
        assert_eq!(scan.entries[0].private_key_wif, single.private_key_wif);
        // The input side: the key in the nonce slot for that index — a plain BIP-32 derivation,
        // no invoice, no counterparty. It must be exactly what the derivation card shows there.
        assert_eq!(
            scan.entries[0].nonce_address,
            derive::derive_from_seed(
                &bip39::mnemonic_to_seed(phrase, "").unwrap(),
                "m/1'/1'/2/7",
                Network::Mainnet
            )
            .unwrap()
            .address
        );
        assert_ne!(scan.entries[0].nonce_address, scan.entries[0].address);
        // The identity is the same key in every row, so it is stated once.
        assert_eq!(scan.identity_public_key, single.identity_public_key);
        // …and the rows differ — a scan that repeated one address would be useless.
        assert_eq!(scan.entries[1].suffix, "[8]");
        assert_eq!(scan.entries[2].suffix, "[9]");
        assert_ne!(scan.entries[0].address, scan.entries[1].address);
        assert_ne!(scan.entries[1].address, scan.entries[2].address);
    }

    /// The invoice conventions are not interchangeable: the same key and the same prefix/suffix
    /// give two different addresses. The `raw` one is what the 0o wallet and paymail service hash,
    /// so the card has to be able to produce exactly that string.
    #[test]
    fn the_raw_invoice_is_the_one_the_wallet_hashes() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let counterparty = "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1";
        let request = EcdhRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix: "7/[0]".to_string(),
            random: String::new(),
            invoice_format: InvoiceFormat::Raw,
        };

        let raw = derive(&request).unwrap();
        assert_eq!(raw.invoice, "0o-to-1o/subscription/7/[0]");

        let brc29 = derive(&EcdhRequest {
            invoice_format: InvoiceFormat::Brc29,
            ..request.clone()
        })
        .unwrap();
        assert_eq!(brc29.invoice, "2-3241645161d8-0o-to-1o/subscription 7/[0]");
        assert_ne!(brc29.address, raw.address);

        // No suffix → the prefix alone, exactly like `verifyEcdhOutput`'s fallback.
        let prefix_only = derive(&EcdhRequest {
            suffix: String::new(),
            random: String::new(),
            ..request.clone()
        })
        .unwrap();
        assert_eq!(prefix_only.invoice, "0o-to-1o/subscription");

        // A scan in raw mode repeats the single derivation of the same suffix.
        let scan = derive_range(&EcdhRangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix_template: "7/[{i}]".to_string(),
            random: String::new(),
            from: 0,
            count: 2,
            invoice_format: InvoiceFormat::Raw,
            nonce_base_path: String::new(),
        })
        .unwrap();
        assert_eq!(scan.entries[0].invoice, raw.invoice);
        assert_eq!(scan.entries[0].address, raw.address);
        assert_eq!(scan.entries[0].private_key_wif, raw.private_key_wif);
        assert_eq!(scan.entries[1].invoice, "0o-to-1o/subscription/7/[1]");
    }

    /// “Off” must not add a byte: an empty random segment yields exactly the base
    /// string, a set one is appended at the end — `prefix/suffix/<random>`.
    #[test]
    fn the_optional_random_is_appended_and_empty_means_absent() {
        assert_eq!(with_extras("p/s".to_string(), ""), "p/s");
        assert_eq!(with_extras("p/s".to_string(), " \t "), "p/s");
        assert_eq!(with_extras("p/s".to_string(), " r "), "p/s/r");
        assert_eq!(with_extras("p/s".to_string(), "c0ffee"), "p/s/c0ffee");
    }

    /// The random segment changes the arithmetic and therefore the address. The scan appends it to **every**
    /// row without touching the suffix — so the nonce address (`<pki_path>/2/i`) still holds.
    #[test]
    fn the_random_segment_changes_the_address_and_keeps_the_nonce_slot() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let counterparty = "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1";
        let request = EcdhRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix: "[0]".to_string(),
            random: String::new(),
            invoice_format: InvoiceFormat::Raw,
        };

        let base = derive(&request).unwrap();
        let with_random = derive(&EcdhRequest {
            random: "c0ffee".to_string(),
            ..request.clone()
        })
        .unwrap();
        // “Off” keeps the old row — and with it the old address.
        assert_eq!(base.invoice, "0o-to-1o/subscription/[0]");
        assert_eq!(with_random.invoice, "0o-to-1o/subscription/[0]/c0ffee");
        assert_ne!(with_random.address, base.address);

        let scan = derive_range(&EcdhRangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key: counterparty.to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix_template: "[{i}]".to_string(),
            random: "c0ffee".to_string(),
            from: 0,
            count: 2,
            invoice_format: InvoiceFormat::Raw,
            nonce_base_path: String::new(),
        })
        .unwrap();

        assert_eq!(scan.entries[0].invoice, "0o-to-1o/subscription/[0]/c0ffee");
        assert_eq!(scan.entries[0].address, with_random.address);
        // The suffix stays the index — otherwise there would be no nonce address left.
        assert_eq!(scan.entries[0].suffix, "[0]");
        assert!(!scan.entries[0].nonce_address.is_empty());
    }

    /// A suffix that is **not** the index has no nonce slot, so it gets no nonce address — a
    /// `7/[0]` invoice belongs to a post/appointment, not to a key in `<pki_path>/2`.
    #[test]
    fn a_non_index_suffix_has_no_nonce_address() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let scan = derive_range(&EcdhRangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key:
                "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1".to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix_template: "7/[{i}]".to_string(),
            random: String::new(),
            from: 0,
            count: 2,
            invoice_format: InvoiceFormat::Raw,
            nonce_base_path: String::new(),
        })
        .unwrap();

        assert!(
            scan.entries
                .iter()
                .all(|entry| entry.nonce_address.is_empty())
        );
        // The ECDH side is unaffected — the row is still a payment address.
        assert!(
            scan.entries
                .iter()
                .all(|entry| entry.address.starts_with('1'))
        );
        assert_ne!(scan.entries[0].address, scan.entries[1].address);

        // `[7]` (brackets only) still *is* the index, so the address stays.
        assert!(suffix_is_index("[7]", 7));
        assert!(suffix_is_index("7", 7));
        assert!(suffix_is_index(" 7 ", 7));
        assert!(!suffix_is_index("[7]", 8));
        assert!(!suffix_is_index("7/[7]", 7));
        assert!(!suffix_is_index("abc", 0));
    }

    /// A pattern the user typed by hand keeps working: without `{i}` the index is appended, and
    /// an empty pattern falls back to the bracket convention.
    #[test]
    fn a_suffix_pattern_without_a_placeholder_counts() {
        assert_eq!(suffix_template(""), "[{i}]");
        assert_eq!(suffix_template("  "), "[{i}]");
        assert_eq!(suffix_template("[{i}]"), "[{i}]");
        assert_eq!(suffix_template("0-"), "0-{i}");
        assert_eq!(suffix_template("abc{i}def"), "abc{i}def");

        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let scan = derive_range(&EcdhRangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key:
                "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc".to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            invoice_format: InvoiceFormat::Brc29,
            nonce_base_path: String::new(),
            prefix: "abc".to_string(),
            suffix_template: "0-".to_string(),
            random: String::new(),
            from: 0,
            count: 2,
        })
        .unwrap();
        assert_eq!(scan.suffix_template, "0-{i}");
        assert_eq!(scan.entries[0].suffix, "0-0");
        assert_eq!(scan.entries[1].suffix, "0-1");
        assert_eq!(scan.entries[0].invoice, "2-3241645161d8-abc 0-0");

        // The cap is the caller's, the count stays honest, and zero is not an empty list.
        let capped =
            derive_range(&EcdhRangeRequest {
                count: 100_000,
                ..EcdhRangeRequest {
                    mnemonic: phrase.to_string(),
                    passphrase: String::new(),
                    path: "m/1'/1'".to_string(),
                    network: Network::Mainnet,
                    counterparty_public_key:
                        "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc"
                            .to_string(),
                    security_level: 2,
                    protocol_id: BRC29_PROTOCOL_ID.to_string(),
                    invoice_format: InvoiceFormat::Brc29,
                    nonce_base_path: String::new(),
                    prefix: "abc".to_string(),
                    suffix_template: String::new(),
                    random: String::new(),
                    from: 0,
                    count: 1,
                }
            })
            .unwrap();
        assert_eq!(capped.limit, SCAN_MAX);
        assert_eq!(capped.entries.len() as u32, SCAN_MAX);
        assert_eq!(capped.total, 100_000);
    }

    /// An index is a **BIP32 child number**, not a free counter: `2^31 − 1` is the last
    /// non-hardened one, `2^31` is a different (hardened) key — and an xpub cannot derive it.
    #[test]
    fn a_scan_refuses_the_hardened_index_range() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let request = EcdhRangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: Network::Mainnet,
            counterparty_public_key:
                "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1".to_string(),
            security_level: 2,
            protocol_id: BRC29_PROTOCOL_ID.to_string(),
            prefix: "0o-to-1o/subscription".to_string(),
            suffix_template: "[{i}]".to_string(),
            random: String::new(),
            from: 0,
            count: 1,
            invoice_format: InvoiceFormat::Raw,
            nonce_base_path: String::new(),
        };

        let error = derive_range(&EcdhRangeRequest {
            from: 0x8000_0000,
            ..request.clone()
        })
        .unwrap_err();
        assert!(
            format!("{error}").contains("non-hardened BIP32 range"),
            "{error}"
        );

        // The window that merely *touches* the ceiling is refused as a whole …
        assert!(
            derive_range(&EcdhRangeRequest {
                from: BIP32_MAX_INDEX,
                count: 2,
                ..request.clone()
            })
            .is_err()
        );

        // … while the last non-hardened index itself still derives.
        let last = derive_range(&EcdhRangeRequest {
            from: BIP32_MAX_INDEX,
            count: 1,
            ..request
        })
        .unwrap();
        assert_eq!(last.entries[0].index, BIP32_MAX_INDEX);
        assert_eq!(
            last.entries[0].invoice,
            "0o-to-1o/subscription/[2147483647]"
        );
    }
}
