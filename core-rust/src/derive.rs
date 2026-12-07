//! BIP-32 derivation, plus the small helpers a generator needs (neutered xpub, P2PKH
//! address, WIF, master fingerprint).
//!
//! The derivation step itself lives in [`crate::bip32`] (78-byte payload, `HASH160`
//! fingerprint, base58check). What this module adds is the part a review has to check
//! against the app's behaviour:
//!
//! * path normalisation (and accepting the `m/0/[0:0;1:0]` form the 0o stack uses),
//! * neutering an xprv into an xpub (version bytes + compressed public key),
//! * `hash160(pubkey)` → P2PKH address, and base58check WIF,
//! * the master fingerprint.

pub use crate::bip32::hash160;
use crate::bip32::{
    ErasingSecretKey, ExtendedKey, MAINNET_PRIVATE, MAINNET_PUBLIC, TESTNET_PRIVATE,
    TESTNET_PUBLIC, p2pkh_address,
};
use crate::bip39::mnemonic_to_sealed_seed;
use crate::{Error, Result};
use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Bitcoin SV network. Kept to the two the app offers — STN uses the testnet prefixes anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Mainnet,
    Testnet,
}

impl Default for Network {
    fn default() -> Self {
        Network::Mainnet
    }
}

impl Network {
    /// Version bytes of an `xprv`/`tprv` payload.
    pub fn private_version(self) -> [u8; 4] {
        match self {
            Network::Mainnet => MAINNET_PRIVATE,
            Network::Testnet => TESTNET_PRIVATE,
        }
    }

    /// Version bytes of an `xpub`/`tpub` payload.
    pub fn public_version(self) -> [u8; 4] {
        match self {
            Network::Mainnet => MAINNET_PUBLIC,
            Network::Testnet => TESTNET_PUBLIC,
        }
    }

    /// First byte of a P2PKH address payload.
    pub fn address_prefix(self) -> u8 {
        match self {
            Network::Mainnet => 0x00,
            Network::Testnet => 0x6f,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
        }
    }

    fn wif_prefix(self) -> u8 {
        match self {
            Network::Mainnet => 0x80,
            Network::Testnet => 0xef,
        }
    }
}

/// Everything the UI shows after a derivation.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Derived {
    /// Normalised path, always with a trailing slash (`m/`, `m/0'/`).
    pub path: String,
    pub xprv: String,
    pub xpub: String,
    pub address: String,
    /// Compressed public key, hex.
    pub public_key: String,
    /// First four bytes of `hash160(master public key)`, hex.
    pub master_fingerprint: String,
    pub depth: u8,
    pub network: Network,
}

/// Master material — what a backup needs in addition to the derived key.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Master {
    pub xprv: String,
    pub xpub: String,
    /// WIF of the master private key (compressed).
    pub wif: String,
    /// Compressed master public key, hex.
    pub public_key: String,
    pub fingerprint: String,
}

/// Strips a trailing `[...]` suffix from a path.
///
/// The 0o stack writes paths as `m/0/[0:0;1:0]`, where the bracket describes which child
/// indices are scanned for addresses. A keypair generator derives one key, so it drops the
/// bracket — but accepts the form, because users copy it from the wallet.
pub fn strip_brackets(path: &str) -> &str {
    match path.find('[') {
        Some(index) => &path[..index],
        None => path,
    }
}

/// The 0o spellings of “relative to the key this card holds”: `path/0/0` is the same path as
/// `m/0/0`, and a child card stores exactly that (`extended_path: 'path/0/0/'`). The prefixes are
/// the ones `TypescriptSV` handles in `wallet/derivationPath.ts` — one list, two languages.
const DERIVATION_PREFIXES: [&str; 6] = [
    "path/history",
    "path/utxo",
    "path",
    "pki",
    "meta",
    "0o-to-1o",
];

/// Everything after a known prefix (or after `m`/`M`). An unknown prefix stays — silently
/// dropping it would derive a different key.
pub fn strip_path_prefix(path: &str) -> &str {
    let lower = path.to_ascii_lowercase();
    for prefix in DERIVATION_PREFIXES {
        if lower == prefix {
            return "";
        }
        if lower.starts_with(prefix) && lower.as_bytes().get(prefix.len()) == Some(&b'/') {
            return &path[prefix.len() + 1..];
        }
    }
    if lower == "m" {
        return "";
    }
    if lower.starts_with("m/") {
        return &path[2..];
    }
    path
}

/// `true` for `m/…` — anything else is relative to a base path (`path/0/0/`, `0/0`).
pub fn is_absolute_path(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.eq_ignore_ascii_case("m") || trimmed.to_ascii_lowercase().starts_with("m/")
}

/// Normalises a derivation path to `m/`, `m/0/`, `m/0'/1/` …
///
/// Accepts `m`, `M`, `m/`, a trailing slash, `h`/`H` for hardened, a `[...]` suffix — and the 0o
/// spellings: `path/0/0/`, `path/history/0`, `pki/1'/1'/` (BRC-157), `meta/1'` and `0o-to-1o/0`
/// all mean the path below the master, and a bare `0/0` is accepted too.
pub fn normalize_path(input: &str) -> Result<String> {
    let trimmed = strip_brackets(input.trim()).trim();
    let without_slash = trimmed.trim_end_matches('/');

    let relative = strip_path_prefix(without_slash).trim_end_matches('/');
    if relative.is_empty() {
        return Ok("m/".to_string());
    }

    let mut segments = Vec::new();
    for (position, segment) in relative.split('/').enumerate() {
        let segment = segment.trim();
        if segment.is_empty() {
            return Err(Error::invalid(format!(
                "path segment {} is empty — no double slashes",
                position + 1
            )));
        }

        let hardened = segment.ends_with(['\'', 'h', 'H']);
        let digits = if hardened {
            &segment[..segment.len() - 1]
        } else {
            segment
        };

        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::invalid(format!(
                "'{segment}' is not a path segment — use a number, optionally followed by ' (hardened)"
            )));
        }

        let index: u32 = digits
            .parse()
            .map_err(|_| Error::invalid(format!("'{segment}' does not fit into a 32-bit index")))?;
        // 2^31 is where hardened indices begin, so a plain index must stay below it.
        if index >= 0x8000_0000 {
            return Err(Error::invalid(format!(
                "index {index} is too large — the maximum is 2147483647"
            )));
        }

        segments.push(if hardened {
            format!("{index}'")
        } else {
            index.to_string()
        });
    }

    Ok(format!("m/{}/", segments.join("/")))
}

/// Resolves the path a derivation actually uses: a **relative** path (`path/0/0/`, `0/0`) is
/// appended to `base`, an absolute one (`m/1'/1'`) wins.
///
/// This is the generator's address row: the card shows `path/0/0/` (the 0o child-card spelling)
/// while the key comes from `m/44'/0'/0'/0/0`.
pub fn resolve_path(base: Option<&str>, path: &str) -> Result<String> {
    if is_absolute_path(path) {
        return normalize_path(path);
    }
    let base = normalize_path(base.unwrap_or("m/"))?;
    let relative = strip_path_prefix(strip_brackets(path.trim()).trim()).trim_end_matches('/');
    if relative.is_empty() {
        return Ok(base);
    }
    if base == "m/" {
        normalize_path(&format!("m/{relative}"))
    } else {
        // `base` ends with '/', `normalize_path` returns one without.
        let base = base.trim_end_matches('/');
        normalize_path(&format!("{base}/{relative}"))
    }
}

/// Splits `m/44'/0'/0'/[0:0;1:0]` into the part before the bracket and the raw bracket content.
fn split_bracket(input: &str) -> (&str, Option<&str>) {
    match input.find('[') {
        None => (input, None),
        Some(open) => {
            let rest = &input[open + 1..];
            let content = match rest.find(']') {
                Some(close) => &rest[..close],
                None => rest,
            };
            (&input[..open], Some(content))
        }
    }
}

/// Drops a trailing scan label (`history`, `utxo`) from the part before a bracket.
///
/// 0o writes root scan paths as `m/4'/13'/history/[0:0;1:0]` — `history` names the scan, not a
/// derivation level, so it must not become a path segment when one key is derived from it.
fn strip_scan_label(head: &str) -> &str {
    let trimmed = head.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    for label in ["/history", "/utxo"] {
        if lower.ends_with(label) {
            return &trimmed[..trimmed.len() - label.len()];
        }
    }
    trimmed
}

/// One written index of a scan range — kept as a span, never expanded during parsing: a typo like
/// `[0:0-2000000000]` must not build two billion numbers before anyone notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexSpan {
    Single(u32),
    Span { start: u32, end: u32 },
}

impl IndexSpan {
    fn bounds(self) -> (u32, u32) {
        match self {
            Self::Single(value) => (value, value),
            Self::Span { start, end } => (start, end),
        }
    }

    fn len(self) -> u64 {
        let (start, end) = self.bounds();
        u64::from(end - start) + 1
    }
}

/// A check every index of a range has to pass.
fn check_index(index: u32) -> Result<()> {
    if index >= 0x8000_0000 {
        return Err(Error::invalid(format!(
            "index {index} is too large — the maximum is 2147483647"
        )));
    }
    Ok(())
}

fn index_error(token: &str) -> Error {
    Error::invalid(format!(
        "'{token}' is not an index — use a number, a range (21-109) or a list (1,3,5)"
    ))
}

/// Reads the bracket content into `type` → indices, ascending by type.
///
/// Grammar as in 0o (`TypescriptSV` `wallet/derivationPath.ts`, the same messages, so both
/// languages refuse the same typos): `[type:values;…]`, values `7`, `21-109` or `1,3,5`.
fn bracket_ranges(content: &str) -> Result<Vec<(u32, Vec<IndexSpan>)>> {
    let mut ranges: Vec<(u32, Vec<IndexSpan>)> = Vec::new();
    for section in content.split(';') {
        let section = section.trim();
        if section.is_empty() {
            continue;
        }
        let (type_text, values_text) = section.split_once(':').ok_or_else(|| {
            Error::invalid(format!(
                "'{section}' is not a scan range — use type:index, e.g. 0:0 or 1:21-109"
            ))
        })?;
        let path_type: u32 = type_text.trim().parse().map_err(|_| {
            Error::invalid(format!(
                "'{section}' is not a scan range — the type must be a number"
            ))
        })?;
        if values_text.trim().is_empty() {
            return Err(Error::invalid(format!(
                "'{section}' is not a scan range — use type:index, e.g. 0:0 or 1:21-109"
            )));
        }

        let mut spans = Vec::new();
        for piece in values_text.split(',') {
            let token = piece.trim();
            if let Some((start_text, end_text)) = token.split_once('-') {
                let start: u32 = start_text.trim().parse().map_err(|_| index_error(token))?;
                let end: u32 = end_text.trim().parse().map_err(|_| index_error(token))?;
                if end < start {
                    return Err(Error::invalid(format!(
                        "'{token}' is a backwards range — write {end}-{start}"
                    )));
                }
                check_index(end)?;
                spans.push(IndexSpan::Span { start, end });
                continue;
            }
            let index: u32 = token.parse().map_err(|_| index_error(token))?;
            check_index(index)?;
            spans.push(IndexSpan::Single(index));
        }
        ranges.push((path_type, spans));
    }

    // Lowest type first — the first reading address of a scan. Stable, so `[0:5;0:7]` keeps the
    // order it was written in.
    ranges.sort_by_key(|(path_type, _)| *path_type);
    Ok(ranges)
}

/// `base` + `type/index` — the concrete path of one scan point.
///
/// 0o derives an address as `…derive(typeIndex).derive(index)` (`electrumx/getBalance.ts`), so
/// **type and index are two segments**: `m/44'/0'/0'` + `0/0` → `m/44'/0'/0'/0/0/`.
#[must_use]
pub fn child_path(base: &str, path_type: u32, index: u32) -> String {
    format!("{}/{path_type}/{index}/", base.trim_end_matches('/'))
}

/// The normalised part before the bracket — the path the scan range hangs on.
fn bracket_base(head: &str) -> Result<String> {
    normalize_path(strip_scan_label(head))
}

/// Every scan point of a bracket path in reading order, plus how many the range names in total.
///
/// `limit` caps the returned points, not the count: a range is unbounded in principle, so the UI
/// decides how many rows it wants and still learns that there are more.
pub fn expand_bracket_points(input: &str, limit: usize) -> Result<(Vec<(u32, u32)>, u64)> {
    let (head, content) = split_bracket(input.trim());
    bracket_base(head)?;
    let Some(content) = content else {
        return Ok((Vec::new(), 0));
    };
    let ranges = bracket_ranges(content)?;
    let total: u64 = ranges
        .iter()
        .flat_map(|(_, spans)| spans.iter())
        .map(|span| span.len())
        .sum();

    let mut points = Vec::new();
    'ranges: for (path_type, spans) in &ranges {
        for span in spans {
            let (start, end) = span.bounds();
            for index in start..=end {
                if points.len() >= limit {
                    break 'ranges;
                }
                points.push((*path_type, index));
            }
        }
    }
    Ok((points, total))
}

/// Flattens a bracket path to **one** concrete path: the lowest type and its first index.
///
/// 0o derives an address as `…derive(typeIndex).derive(index)` (`electrumx/getBalance.ts`), so a
/// range `[0:7]` means `base/0/7` — **type and index are two segments**. `m/44'/0'/0'/[0:0;1:0]`
/// → `m/44'/0'/0'/0/0`, the first receiving address; a whole scan walks
/// [`expand_bracket_points`]. Without a bracket the path is normalised and returned unchanged. A
/// broken bracket is an error — a typo must not silently derive some other key.
pub fn bracket_child_path(input: &str) -> Result<String> {
    let (head, content) = split_bracket(input.trim());
    let base = bracket_base(head)?;
    let Some(content) = content else {
        return Ok(base);
    };

    let ranges = bracket_ranges(content)?;
    let Some((path_type, spans)) = ranges.first() else {
        return Ok(base);
    };
    let Some(span) = spans.first() else {
        return Ok(base);
    };
    let (index, _) = span.bounds();
    Ok(child_path(&base, *path_type, index))
}

/// The scan base of a bracket path plus its scan points — what a range listing needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BracketScan {
    /// The normalised path the range hangs on, with the trailing slash (`m/44'/0'/0'/`).
    pub base: String,
    /// `type/index` pairs in reading order, capped by the caller's limit.
    pub points: Vec<(u32, u32)>,
    /// How many points the range names in total — `points` may be capped.
    pub total: u64,
}

/// The base path of a bracket path plus its scan points.
pub fn resolve_child_range(base: Option<&str>, path: &str, limit: usize) -> Result<BracketScan> {
    let absolute = if is_absolute_path(path) {
        path.trim().to_string()
    } else {
        let (head, bracket) = split_bracket(path.trim());
        let relative = strip_path_prefix(head.trim()).trim_end_matches('/');
        let resolved = if relative.is_empty() {
            normalize_path(base.unwrap_or("m/"))?
        } else {
            resolve_path(base, relative)?
        };
        match bracket {
            None => resolved,
            Some(content) => format!("{}/[{content}]", resolved.trim_end_matches('/')),
        }
    };

    let (head, content) = split_bracket(&absolute);
    let root = bracket_base(head)?;
    if content.is_none() {
        return Ok(BracketScan {
            base: root,
            points: Vec::new(),
            total: 0,
        });
    }
    let (points, total) = expand_bracket_points(&absolute, limit)?;
    Ok(BracketScan {
        base: root,
        points,
        total,
    })
}

/// Like [`resolve_path`], but keeps the bracket through the join and returns the flattened child
/// — the generator's bracket mode: one field, `path/0/[0:0;1:0]`, one key.
pub fn resolve_child_path(base: Option<&str>, path: &str) -> Result<String> {
    let scan = resolve_child_range(base, path, 1)?;
    match scan.points.first() {
        // `base` is the scan base, so the child is `base/type/index`.
        Some((path_type, index)) => Ok(child_path(&scan.base, *path_type, *index)),
        None => {
            if has_bracket(path) {
                Ok(scan.base)
            } else {
                // No scan range: the plain resolution decides (and keeps `path/0/0/` working).
                resolve_path(base, path)
            }
        }
    }
}

/// `true` when the text carries a `[…]` scan range.
#[must_use]
pub fn has_bracket(path: &str) -> bool {
    path.contains('[')
}

fn crypto_error(error: impl std::fmt::Display) -> Error {
    Error::Crypto(error.to_string())
}

/// The root path, as the serde default for commands that take a path.
pub fn root_path() -> String {
    "m/".to_string()
}

/// WIF for any private key (the derived key, or a BRC-42 child key).
pub fn wif_for(private: &SecretKey, network: Network) -> Result<String> {
    let bytes = Zeroizing::new(private.to_secret_bytes());
    wif(&*bytes, network)
}

/// The **private** key at `path`, as a secp scalar — what an ECDH derivation needs.
///
/// Deliberately the same normalisation and the same derivation as [`derive`], so "the key at
/// `m/1'/1'`" cannot mean two different things in two cards of the UI.
pub fn derive_identity_secret(
    mnemonic: &str,
    passphrase: &str,
    path: &str,
    network: Network,
) -> Result<ErasingSecretKey> {
    let seed = mnemonic_to_sealed_seed(mnemonic, passphrase)?;
    identity_secret_from_seed(seed.as_slice(), path, network)
}

/// The same key from an already hashed seed — a suffix scan walks many invoices on one identity,
/// and PBKDF2 must not run per row.
pub fn identity_secret_from_seed(
    seed: &[u8],
    path: &str,
    network: Network,
) -> Result<ErasingSecretKey> {
    let master = ExtendedKey::from_seed(seed, network.private_version())?;
    let normalized = normalize_path(path)?;
    let key = if normalized == "m/" {
        master
    } else {
        let relative = normalized.trim_start_matches("m/").trim_end_matches('/');
        derive_path(&master, relative)?
    };
    if !key.is_private() {
        return Err(Error::Crypto(
            "an ECDH derivation needs a private identity key, but the path resolved to a public key"
                .to_string(),
        ));
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(key.key());
    SecretKey::from_secret_bytes(*bytes)
        .map(ErasingSecretKey::new)
        .map_err(crypto_error)
}

fn wif(private_key: &[u8], network: Network) -> Result<String> {
    if private_key.len() != 32 {
        return Err(Error::Crypto(format!(
            "private key must be 32 bytes, got {}",
            private_key.len()
        )));
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(38));
    payload.push(network.wif_prefix());
    payload.extend_from_slice(private_key);
    // The trailing 0x01 marks a compressed public key (BIP-32 keys are always compressed).
    payload.push(0x01);
    // bsv58::encode is raw base58 — the double-SHA256 checksum is the caller's job.
    let checksum = Sha256::digest(Sha256::digest(payload.as_slice()));
    payload.extend_from_slice(&checksum[..4]);
    Ok(bsv58::encode(payload.as_slice()))
}

/// Walks a relative path (`0'/1`) on top of `master`.
///
/// One BIP-32 step per segment. The parent fingerprint, the child number and the chain code
/// are written by [`ExtendedKey::derive_child`] — nothing to correct afterwards.
fn derive_path(master: &ExtendedKey, relative: &str) -> Result<ExtendedKey> {
    let mut key = master.clone();
    for part in relative.split('/').filter(|part| !part.is_empty()) {
        let hardened = part.ends_with('\'');
        let digits = part.trim_end_matches('\'');
        let index: u32 = digits
            .parse()
            .map_err(|_| Error::invalid(format!("'{part}' is not a path segment")))?;
        let index = if hardened {
            index | crate::bip32::HARDENED_OFFSET
        } else {
            index
        };
        key = key.derive_child(index)?;
    }
    Ok(key)
}

/// Derives a keypair from a raw BIP-32 seed.
pub fn derive_from_seed(seed: &[u8], path: &str, network: Network) -> Result<Derived> {
    if seed.len() < 16 {
        return Err(Error::invalid("a BIP-32 seed has at least 128 bit"));
    }

    let master = ExtendedKey::from_seed(seed, network.private_version())?;
    let normalized = normalize_path(path)?;

    let derived = if normalized == "m/" {
        master.clone()
    } else {
        let relative = normalized.trim_start_matches("m/").trim_end_matches('/');
        derive_path(&master, relative)?
    };

    let public_key = derived.public_key()?;
    let master_public = master.public_key()?;
    let xpub = derived.neuter(network.public_version())?;
    let address = p2pkh_address(network.address_prefix(), &hash160(&public_key));
    let fingerprint = hex::encode(&hash160(&master_public)[..4]);

    Ok(Derived {
        path: normalized,
        xprv: derived.encode(),
        xpub: xpub.encode(),
        address,
        public_key: hex::encode(public_key),
        master_fingerprint: fingerprint,
        depth: derived.depth(),
        network,
    })
}

/// Derives a keypair from a mnemonic (and optional BIP-39 passphrase).
pub fn derive(mnemonic: &str, passphrase: &str, path: &str, network: Network) -> Result<Derived> {
    let seed = mnemonic_to_sealed_seed(mnemonic, passphrase)?;
    derive_from_seed(seed.as_slice(), path, network)
}

/// Master keys for the backup file (`m_extended_privkey`, `m_wif`, `m_extended_publickey`).
pub fn master(mnemonic: &str, passphrase: &str, network: Network) -> Result<Master> {
    let seed = mnemonic_to_sealed_seed(mnemonic, passphrase)?;
    let extended = ExtendedKey::from_seed(seed.as_slice(), network.private_version())?;
    let public_key = extended.public_key()?;
    let private_key = extended.key();

    Ok(Master {
        xprv: extended.encode(),
        xpub: extended.neuter(network.public_version())?.encode(),
        wif: wif(private_key, network)?,
        public_key: hex::encode(public_key),
        fingerprint: hex::encode(&hash160(&public_key)[..4]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-32 test vector 1 seed (`000102030405060708090a0b0c0d0e0f`).
    const VECTOR_SEED: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    #[test]
    fn paths_are_normalised_the_one_way_the_app_uses_them() {
        for input in ["m", "M", "m/", " m "] {
            assert_eq!(normalize_path(input).unwrap(), "m/");
        }
        // A path does not start with a slash.
        assert!(normalize_path("/m/").is_err());
        assert_eq!(normalize_path("m/0").unwrap(), "m/0/");
        assert_eq!(normalize_path("m/0h/1H").unwrap(), "m/0'/1'/");
        assert_eq!(normalize_path("m/44'/0'/0'").unwrap(), "m/44'/0'/0'/");
        // The 0o wallet writes the scan indices in brackets — accept and drop them.
        assert_eq!(normalize_path("m/0/[0:0;1:0]").unwrap(), "m/0/");
        assert_eq!(normalize_path("m/[0:0;1:0]").unwrap(), "m/");
    }

    /// `path/0/0/` is the 0o spelling of `m/0/0` — the address row shows the first, the key
    /// comes from the second.
    #[test]
    fn the_zero_oh_prefixes_mean_the_same_path_as_m() {
        assert_eq!(normalize_path("path/0/0/").unwrap(), "m/0/0/");
        assert_eq!(normalize_path("path/0/0").unwrap(), "m/0/0/");
        assert_eq!(normalize_path("path/history/0/0").unwrap(), "m/0/0/");
        assert_eq!(normalize_path("path/utxo/0").unwrap(), "m/0/");
        assert_eq!(normalize_path("meta/1'").unwrap(), "m/1'/");
        assert_eq!(normalize_path("0o-to-1o/0").unwrap(), "m/0/");
        assert_eq!(normalize_path("path/").unwrap(), "m/");
        // BRC-157: `pki/<branch>'/<profile>'/` is the canonical identity spelling — the same
        // hardened path, so a pasted `pki/1'/1'/` and `m/1'/1'` must not drift apart.
        assert_eq!(normalize_path("pki/1'/1'/").unwrap(), "m/1'/1'/");
        assert_eq!(normalize_path("pki/0'/3'").unwrap(), "m/0'/3'/");
        assert_eq!(normalize_path("PKI/0'/0'/").unwrap(), "m/0'/0'/");
        assert_eq!(normalize_path("pki").unwrap(), "m/");
        // A bare relative path is the same thing without the prefix.
        assert_eq!(normalize_path("0/0").unwrap(), "m/0/0/");
        assert_eq!(normalize_path("1h/2").unwrap(), "m/1'/2/");
        // An unknown prefix is not silently dropped — it is a bad segment.
        assert!(normalize_path("banana/0").is_err());
    }

    #[test]
    fn a_relative_path_is_appended_to_the_base() {
        // The generator's address row: `path/0/0/` under `m/44'/0'/0'`.
        assert_eq!(
            resolve_path(Some("m/44'/0'/0'"), "path/0/0/").unwrap(),
            "m/44'/0'/0'/0/0/"
        );
        assert_eq!(
            resolve_path(Some("m/44'/0'/0'/"), "0/0").unwrap(),
            "m/44'/0'/0'/0/0/"
        );
        assert_eq!(resolve_path(Some("m/"), "path/0/0/").unwrap(), "m/0/0/");
        assert_eq!(resolve_path(None, "path/0/0/").unwrap(), "m/0/0/");
        // An absolute path wins over the base.
        assert_eq!(
            resolve_path(Some("m/44'/0'/0'"), "m/1'/1'").unwrap(),
            "m/1'/1'/"
        );
        assert_eq!(resolve_path(Some("m/0'"), "M/1").unwrap(), "m/1/");
        // Nothing relative: the base alone.
        assert_eq!(resolve_path(Some("m/0'"), "path/").unwrap(), "m/0'/");
        assert_eq!(resolve_path(Some("m/0'"), "").unwrap(), "m/0'/");
        // Both sides are validated, not concatenated blindly.
        assert!(resolve_path(Some("nonsense"), "path/0").is_err());
        assert!(resolve_path(Some("m/0'"), "path/x").is_err());
    }

    /// The 0o scan range in brackets: one key per field — the lowest type and its first index.
    #[test]
    fn a_bracket_range_flattens_to_its_first_index() {
        assert_eq!(
            bracket_child_path("m/44'/0'/0'/[0:0;1:0]").unwrap(),
            "m/44'/0'/0'/0/0/"
        );
        // Type and index are two segments: `[0:7]` is `…/0/7`, not `…/7`.
        assert_eq!(
            bracket_child_path("m/44'/0'/0'/[0:7;1:3]").unwrap(),
            "m/44'/0'/0'/0/7/"
        );
        assert_eq!(
            bracket_child_path("m/4'/13'/history/[0:21-29]").unwrap(),
            "m/4'/13'/0/21/"
        );
        assert_eq!(bracket_child_path("m/0/[1:1,3,5]").unwrap(), "m/0/1/1/");
        // 0o writes a trailing semicolon — it must not become a third range.
        assert_eq!(bracket_child_path("path/[0:2;1:4;]").unwrap(), "m/0/2/");
        // Twetch stores its leaf as `[0:0]`.
        assert_eq!(
            bracket_child_path("m/44'/0'/0'/[0:0]").unwrap(),
            "m/44'/0'/0'/0/0/"
        );
        // No bracket: the plain path.
        assert_eq!(bracket_child_path("m/0/0").unwrap(), "m/0/0/");
        // Broken brackets are errors, never a silent guess.
        assert!(bracket_child_path("m/0/[x]").is_err());
        assert!(bracket_child_path("m/0/[0:]").is_err());
        assert!(bracket_child_path("m/0/[0:abc]").is_err());
    }

    #[test]
    fn the_bracket_survives_a_relative_base() {
        assert_eq!(
            resolve_child_path(Some("m/44'/0'/0'"), "path/[0:0;1:0]").unwrap(),
            "m/44'/0'/0'/0/0/"
        );
        assert_eq!(
            resolve_child_path(Some("m/44'/0'/0'"), "path/0/[0:0;1:0]").unwrap(),
            "m/44'/0'/0'/0/0/0/"
        );
        assert_eq!(resolve_child_path(None, "m/0/[0:0]").unwrap(), "m/0/0/0/");
        // Absolute bracket paths win over the base, like plain ones.
        assert_eq!(
            resolve_child_path(Some("m/44'/0'/0'"), "m/1'/[0:1]").unwrap(),
            "m/1'/0/1/"
        );
        // Without a bracket it is just `resolve_path`.
        assert_eq!(
            resolve_child_path(Some("m/44'/0'/0'"), "path/0/0/").unwrap(),
            "m/44'/0'/0'/0/0/"
        );
    }

    /// A range names many scan points; the listing shows them in reading order.
    #[test]
    fn a_range_expands_to_every_scan_point_in_reading_order() {
        let (points, total) = expand_bracket_points("m/44'/0'/0'/[0:0-2;1:0]", 64).unwrap();
        assert_eq!(points, vec![(0, 0), (0, 1), (0, 2), (1, 0)]);
        assert_eq!(total, 4);

        // Written the other way round, the lowest type still comes first.
        let (points, _) = expand_bracket_points("m/0/[1:3;0:7-8]", 64).unwrap();
        assert_eq!(points, vec![(0, 7), (0, 8), (1, 3)]);

        // Lists keep the written order, duplicates included — the user wrote them.
        let (points, total) = expand_bracket_points("m/0/[1:5,2,5]", 64).unwrap();
        assert_eq!(points, vec![(1, 5), (1, 2), (1, 5)]);
        assert_eq!(total, 3);

        // Nothing to expand without a bracket.
        assert_eq!(expand_bracket_points("m/0/0", 64).unwrap(), (Vec::new(), 0));
    }

    /// The cap limits the returned rows, not the count — the UI needs to know there is more.
    #[test]
    fn a_range_is_capped_but_still_counted() {
        let (points, total) = expand_bracket_points("m/0/[0:0-9;1:0-4]", 3).unwrap();
        assert_eq!(points.len(), 3);
        assert_eq!(total, 15);

        // A span nobody should ever materialise: counted without building it.
        let (points, total) = expand_bracket_points("m/0/[0:0-2000000000]", 2).unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(total, 2_000_000_001);
    }

    #[test]
    fn a_broken_range_is_refused_instead_of_scanning_the_wrong_indices() {
        assert!(
            expand_bracket_points("m/0/[0:3-1]", 8)
                .unwrap_err()
                .to_string()
                .contains("backwards range")
        );
        assert!(expand_bracket_points("m/0/[0:0,a]", 8).is_err());
        assert!(expand_bracket_points("m/0/[x:0]", 8).is_err());
        // An index at the hardened boundary cannot be a plain child.
        assert!(expand_bracket_points("m/0/[0:2147483648]", 8).is_err());
    }

    /// The range listing: the base the scan hangs on plus its points, relative paths included.
    #[test]
    fn a_range_resolves_against_the_base_like_one_key_does() {
        let scan = resolve_child_range(Some("m/44'/0'/0'"), "path/[0:0-1]", 8).unwrap();
        assert_eq!(scan.base, "m/44'/0'/0'/");
        assert_eq!(scan.points, vec![(0, 0), (0, 1)]);
        assert_eq!(scan.total, 2);
        assert_eq!(child_path(&scan.base, 0, 1), "m/44'/0'/0'/0/1/");

        // The scan label in front of the bracket is not a derivation level.
        let scan = resolve_child_range(None, "m/4'/13'/history/[0:21-22]", 8).unwrap();
        assert_eq!(scan.base, "m/4'/13'/");
        assert_eq!(scan.points, vec![(0, 21), (0, 22)]);

        // No bracket: the resolved path, no points.
        let scan = resolve_child_range(Some("m/44'/0'/0'"), "path/0/0/", 8).unwrap();
        assert_eq!(scan.base, "m/44'/0'/0'/0/0/");
        assert!(scan.points.is_empty());
        assert_eq!(scan.total, 0);
    }

    #[test]
    fn nonsense_paths_are_rejected_with_a_readable_message() {
        assert!(normalize_path("m/0//1").is_err());
        assert!(normalize_path("m/x").is_err());
        assert!(normalize_path("m/0''").is_err());
        let too_large = "m/2147483648";
        assert!(
            normalize_path(too_large)
                .unwrap_err()
                .to_string()
                .contains("too large")
        );
    }

    /// Official BIP-32 test vector 1, master keys.
    #[test]
    fn master_matches_bip32_test_vector_1() {
        let derived = derive_from_seed(&VECTOR_SEED, "m/", Network::Mainnet).unwrap();
        assert_eq!(
            derived.xprv,
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        );
        assert_eq!(
            derived.xpub,
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        );
        assert_eq!(derived.path, "m/");
        assert_eq!(derived.depth, 0);
        // BIP-32 vector 1: master fingerprint 3442193e.
        assert_eq!(derived.master_fingerprint, "3442193e");
    }

    /// Official BIP-32 test vector 1, hardened child `m/0'`.
    #[test]
    fn hardened_child_matches_bip32_test_vector_1() {
        let derived = derive_from_seed(&VECTOR_SEED, "m/0'", Network::Mainnet).unwrap();
        assert_eq!(
            derived.xprv,
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"
        );
        assert_eq!(
            derived.xpub,
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
        );
        assert_eq!(derived.depth, 1);
        // The fingerprint stays the *master's* — that is what identifies the seed, not the node.
        assert_eq!(derived.master_fingerprint, "3442193e");
    }

    /// Normal and hardened children must not collide, and `h` must equal `'`.
    #[test]
    fn hardened_and_normal_paths_differ() {
        let normal = derive_from_seed(&VECTOR_SEED, "m/0", Network::Mainnet).unwrap();
        let hardened = derive_from_seed(&VECTOR_SEED, "m/0'", Network::Mainnet).unwrap();
        assert_ne!(normal.xprv, hardened.xprv);

        let with_h = derive_from_seed(&VECTOR_SEED, "m/0h", Network::Mainnet).unwrap();
        assert_eq!(with_h.xprv, hardened.xprv);
    }

    /// Testnet only changes the version bytes, never the derived secret.
    #[test]
    fn testnet_swaps_the_prefixes_only() {
        let mainnet = derive_from_seed(&VECTOR_SEED, "m/0'", Network::Mainnet).unwrap();
        let testnet = derive_from_seed(&VECTOR_SEED, "m/0'", Network::Testnet).unwrap();

        assert!(mainnet.xprv.starts_with("xprv"));
        assert!(mainnet.xpub.starts_with("xpub"));
        assert!(testnet.xprv.starts_with("tprv"));
        assert!(testnet.xpub.starts_with("tpub"));

        // Same key, different encoding: decoding the payload must be identical apart from
        // the version bytes.
        let a = ExtendedKey::decode(&mainnet.xprv).unwrap();
        let b = ExtendedKey::decode(&testnet.xprv).unwrap();
        assert_eq!(a.0[4..], b.0[4..]);

        assert!(mainnet.address.starts_with('1'));
        assert!(!testnet.address.starts_with('1'));
    }

    /// A public key inside the xpub must belong to the private key inside the xprv.
    #[test]
    fn the_xpub_carries_the_public_key_of_the_xprv() {
        let derived = derive_from_seed(&VECTOR_SEED, "m/0'/1", Network::Mainnet).unwrap();
        let xpub = ExtendedKey::decode(&derived.xpub).unwrap();
        assert!(!xpub.is_private());
        assert_eq!(derived.public_key, hex::encode(xpub.key()));
        assert_eq!(derived.public_key.len(), 66);
    }

    /// The same mnemonic always produces the same key — and a different passphrase does not.
    #[test]
    fn mnemonic_derivation_is_stable_and_passphrase_sensitive() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let first = derive(phrase, "", "m/0'", Network::Mainnet).unwrap();
        let second = derive(phrase, "", "m/0'", Network::Mainnet).unwrap();
        assert_eq!(first.xprv, second.xprv);
        assert_eq!(first.address, second.address);

        let with_passphrase = derive(phrase, "TREZOR", "m/0'", Network::Mainnet).unwrap();
        assert_ne!(with_passphrase.xprv, first.xprv);
        assert_ne!(with_passphrase.address, first.address);
    }

    #[test]
    fn master_material_is_internally_consistent() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let master = master(phrase, "", Network::Mainnet).unwrap();
        let derived_root = derive(phrase, "", "m/", Network::Mainnet).unwrap();

        assert_eq!(master.xprv, derived_root.xprv);
        assert_eq!(master.xpub, derived_root.xpub);
        assert_eq!(master.public_key, derived_root.public_key);
        assert_eq!(master.fingerprint, derived_root.master_fingerprint);
        // WIF of the master key: 5… on mainnet, c… on testnet (compressed).
        assert!(
            master.wif.starts_with('5')
                || master.wif.starts_with('K')
                || master.wif.starts_with('L')
        );
    }

    /// End-to-end pin for the all-`abandon` phrase. The values were produced by an
    /// independent BIP-39/BIP-32 implementation (Python, stdlib only) and not by this crate —
    /// that is what makes this test a cross-check instead of a snapshot.
    #[test]
    fn the_reference_phrase_yields_the_reference_keys() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let derived = derive(phrase, "", "m/", Network::Mainnet).unwrap();

        assert_eq!(
            derived.xprv,
            "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"
        );
        assert_eq!(
            derived.public_key,
            "03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494"
        );
        assert_eq!(derived.address, "1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19");

        let master = master(phrase, "", Network::Mainnet).unwrap();
        assert_eq!(
            master.wif,
            "Kx2nc8CerNfcsutaet3rPwVtxQvXuQTYxw1mSsfFHsWExJ9xVpLf"
        );
        assert_eq!(master.fingerprint, "73c5da0a");
    }
}
