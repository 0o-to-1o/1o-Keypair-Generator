//! One transport-neutral API for the operations the UI performs.
//!
//! Two callers exist and both must behave identically:
//!
//! * the Tauri shell (`src-tauri/src/commands.rs`) — desktop and Android,
//! * the browser build (`wasm/`, `wasm-bindgen`) — same UI, no install.
//!
//! So the request/response types and the dispatch live **here**, once. A shell adds no
//! decisions of its own: it validates the shape, calls one function, and maps the error to a
//! string. Anything that looks like a decision belongs in a module of this crate.

use crate::{Error, Result, backup, bip39, derive, ecdh, entropy};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// JS → Rust for `generate`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateRequest {
    pub word_count: usize,
    #[serde(default)]
    pub language: bip39::MnemonicLanguage,
    #[serde(default)]
    pub entropy: entropy::EntropyRequest,
}

/// Rust → JS for `generate`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedMnemonic {
    pub mnemonic: String,
    pub words: Vec<String>,
    /// Raw entropy, hex — shown so the result can be checked against another tool.
    pub entropy_hex: String,
    /// `system`, `dice+mix`, `hex+replace`, …
    pub source: String,
    pub user_bits: f64,
    pub word_count: usize,
    pub language: bip39::MnemonicLanguage,
}

/// Result of checking a typed/pasted phrase. Never contains the phrase itself.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MnemonicValidation {
    pub valid: bool,
    pub word_count: usize,
    pub error: Option<String>,
    pub entropy_hex: Option<String>,
    pub language: Option<bip39::MnemonicLanguage>,
    pub checksum_verified: bool,
}

/// JS → Rust for `validate`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateRequest {
    pub mnemonic: String,
    #[serde(default)]
    pub custom_wordlist: Option<Vec<String>>,
}

/// JS → Rust for `derive`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeriveRequest {
    pub mnemonic: String,
    #[serde(default)]
    pub passphrase: String,
    /// Absolute path (`m/44'/0'/0'`) or relative to `base_path` (`path/0/0/`, `0/0`).
    #[serde(default = "root_path")]
    pub path: String,
    /// Reference for a relative `path` — the address row shows `path/0/0/` while the key comes
    /// from `m/44'/0'/0'/0/0`. Ignored when `path` is absolute.
    #[serde(default)]
    pub base_path: Option<String>,
    /// Interpret a `[…]` scan range: `m/44'/0'/0'/[0:0;1:0]` derives the first index of every
    /// type (`…/0/0`) instead of dropping the bracket.
    #[serde(default)]
    pub bracket_child: bool,
    #[serde(default)]
    pub network: derive::Network,
}

fn root_path() -> String {
    "m/".to_string()
}

/// JS → Rust for `derive_range`: every address of a bracket scan range.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeRequest {
    pub mnemonic: String,
    #[serde(default)]
    pub passphrase: String,
    /// The path with the scan range (`m/44'/0'/0'/[0:0-9;1:0]`), absolute or relative to
    /// `base_path` (`path/[0:0-9]`).
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub base_path: Option<String>,
    #[serde(default)]
    pub network: derive::Network,
    /// How many rows the caller wants. A range is unbounded in principle (`[0:0-2000000000]`),
    /// so the cap belongs to the request — `total` still reports the real count.
    #[serde(default = "range_limit")]
    pub limit: usize,
}

/// The most rows one request may ask for — the caller's `limit` is clamped to this.
pub const RANGE_MAX: usize = 200;

fn range_limit() -> usize {
    20
}

/// One scan point: `type/index` plus the address and public key of that path.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeAddress {
    /// Absolute path, with the trailing slash the rest of the API uses (`m/44'/0'/0'/0/1/`).
    pub path: String,
    /// 0 = receiving chain, 1 = change chain.
    pub path_type: u32,
    pub index: u32,
    pub address: String,
    pub public_key: String,
}

/// Rust → JS for `derive_range`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeAddresses {
    /// The normalised path the range hangs on — the base a row's `type/index` is appended to.
    pub base: String,
    pub addresses: Vec<RangeAddress>,
    /// How many scan points the range names in total, capped rows or not.
    pub total: u64,
    /// The cap that was applied.
    pub limit: usize,
}

/// JS → Rust for `import_backup`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportRequest {
    /// The file's text, exactly as read — parsing is the core's job, not the UI's.
    pub json: String,
}

/// JS → Rust for `derive_from_seed`: the BIP-39 seed arrives already computed.
///
/// Why this exists: the seed is the only step of a derivation that Zeta implements as well, so the
/// dev switch (`OO_KEYPAIR_BACKEND=zeta`) lets Zeta hash the seed and Rust do the curve arithmetic.
/// The app never invents a seed — it passes on what the chosen backend produced.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedDeriveRequest {
    /// 64-byte BIP-39 seed, hex. A different length is refused instead of being padded.
    pub seed_hex: String,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub base_path: Option<String>,
    #[serde(default)]
    pub bracket_child: bool,
    #[serde(default)]
    pub network: derive::Network,
}

/// JS → Rust for `derive_range_from_seed`: the same listing, from an already computed seed.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeedRangeRequest {
    pub seed_hex: String,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub base_path: Option<String>,
    #[serde(default)]
    pub network: derive::Network,
    #[serde(default = "range_limit")]
    pub limit: usize,
}

/// Decodes the `seedHex` of a seed-based request: exactly the 64 bytes BIP-39 defines.
fn seed_bytes(seed_hex: &str) -> Result<Zeroizing<[u8; 64]>> {
    let decoded = hex::decode(seed_hex.trim())
        .map_err(|error| Error::invalid(format!("the seed is not valid hex: {error}")))?;
    let bytes: [u8; 64] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| Error::invalid(format!("a BIP-39 seed is 64 bytes, got {}", decoded.len())))?;
    Ok(Zeroizing::new(bytes))
}

/// JS → Rust for `build_backup`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRequest {
    pub mnemonic: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub network: derive::Network,
    #[serde(default)]
    pub format: backup::ExportFormat,
    /// Local time `YYYY-MM-DDTHH-MM-SS`, used in the suggested file name.
    ///
    /// The caller supplies it: this crate makes no assumption about a clock (the browser has
    /// `Date`, the shell has `chrono` with a real time zone).
    #[serde(default)]
    pub stamp: Option<String>,
    /// RFC-3339 time for the `created` field of the file — supplied for the same reason.
    #[serde(default)]
    pub created: Option<String>,
}

/// Rust → JS for `build_backup`: the text plus a name to propose in the save dialog.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupOutput {
    pub json: String,
    pub file_name: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn generate(request: &GenerateRequest) -> Result<GeneratedMnemonic> {
    let resolved = entropy::resolve(request.word_count, &request.entropy)?;
    let mnemonic = bip39::entropy_to_mnemonic_in_language(&resolved.bytes, request.language)?;

    Ok(GeneratedMnemonic {
        words: mnemonic.split(' ').map(str::to_string).collect(),
        mnemonic,
        entropy_hex: hex(&resolved.bytes),
        source: resolved.source,
        user_bits: resolved.user_bits,
        word_count: request.word_count,
        language: request.language,
    })
}

#[must_use]
pub fn validate(mnemonic: &str) -> MnemonicValidation {
    validate_with_custom_wordlist(mnemonic, None)
}

#[must_use]
pub fn validate_request(request: &ValidateRequest) -> MnemonicValidation {
    validate_with_custom_wordlist(&request.mnemonic, request.custom_wordlist.as_deref())
}

fn validate_with_custom_wordlist(
    mnemonic: &str,
    custom_wordlist: Option<&[String]>,
) -> MnemonicValidation {
    let word_count = bip39::normalize_mnemonic(mnemonic)
        .split(' ')
        .filter(|word| !word.is_empty())
        .count();

    if let Some(custom_words) = custom_wordlist {
        if !bip39::SUPPORTED_WORD_COUNTS.contains(&word_count) {
            return MnemonicValidation {
                valid: false,
                word_count,
                error: Some(format!(
                    "a mnemonic has 12, 15, 18, 21 or 24 words — got {word_count}"
                )),
                entropy_hex: None,
                language: None,
                checksum_verified: false,
            };
        }

        if bip39::custom_wordlist_is_bip39_compatible(custom_words) {
            return match bip39::mnemonic_to_entropy_with_custom_wordlist(mnemonic, custom_words) {
                Ok(bytes) => MnemonicValidation {
                    valid: true,
                    word_count,
                    error: None,
                    entropy_hex: Some(hex(&bytes)),
                    language: None,
                    checksum_verified: true,
                },
                Err(error) => MnemonicValidation {
                    valid: false,
                    word_count,
                    error: Some(error.to_string()),
                    entropy_hex: None,
                    language: None,
                    checksum_verified: false,
                },
            };
        }

        let all_words_known = bip39::mnemonic_words_are_in_custom_wordlist(mnemonic, custom_words);
        return MnemonicValidation {
            valid: all_words_known,
            word_count,
            error: (!all_words_known)
                .then(|| "one or more words are not in the imported custom wordlist".to_string()),
            entropy_hex: None,
            language: None,
            checksum_verified: false,
        };
    }

    let detected_language = bip39::language_for_mnemonic(mnemonic);
    match bip39::detect_mnemonic(mnemonic) {
        Ok((bytes, language)) => MnemonicValidation {
            valid: true,
            word_count,
            error: None,
            entropy_hex: Some(hex(&bytes)),
            language: Some(language),
            checksum_verified: true,
        },
        Err(error) => MnemonicValidation {
            valid: false,
            word_count,
            error: Some(error.to_string()),
            entropy_hex: None,
            language: detected_language,
            checksum_verified: false,
        },
    }
}

pub fn derive_keypair(request: &DeriveRequest) -> Result<derive::Derived> {
    let path = resolved_path(
        request.bracket_child,
        request.base_path.as_deref(),
        &request.path,
    )?;
    derive::derive(
        &request.mnemonic,
        &request.passphrase,
        &path,
        request.network,
    )
}

/// The same keypair from an already computed seed — the Zeta-backed half of the dev switch.
///
/// # Errors
/// A seed that is not 64 bytes of hex, or any path error the mnemonic route would also raise.
pub fn derive_keypair_from_seed(request: &SeedDeriveRequest) -> Result<derive::Derived> {
    let seed = seed_bytes(&request.seed_hex)?;
    let path = resolved_path(
        request.bracket_child,
        request.base_path.as_deref(),
        &request.path,
    )?;
    derive::derive_from_seed(&seed[..], &path, request.network)
}

/// `path` may be relative (`path/0/0/`) and carry a scan range (`[0:0;1:0]`) — both are resolved
/// here, once for every transport and for both seed sources.
fn resolved_path(bracket_child: bool, base_path: Option<&str>, path: &str) -> Result<String> {
    if bracket_child {
        derive::resolve_child_path(base_path, path)
    } else {
        derive::resolve_path(base_path, path)
    }
}

pub fn derive_payment_key(request: &ecdh::EcdhRequest) -> Result<ecdh::EcdhDerived> {
    ecdh::derive(request)
}

/// A suffix scan on the payment-key arithmetic — the recovery listing under the ECDH card.
pub fn derive_ecdh_range(request: &ecdh::EcdhRangeRequest) -> Result<ecdh::EcdhRangeAddresses> {
    ecdh::derive_range(request)
}

/// Every address of a bracket scan range — the listing under the bracket field.
///
/// The seed is hashed **once**: PBKDF2 is the expensive part of a derivation, and a 20-row list
/// would otherwise pay it 20 times.
pub fn derive_range(request: &RangeRequest) -> Result<RangeAddresses> {
    let seed = Zeroizing::new(bip39::mnemonic_to_seed(
        &request.mnemonic,
        &request.passphrase,
    )?);
    range_addresses(
        &seed[..],
        request.base_path.as_deref(),
        &request.path,
        request.limit,
        request.network,
    )
}

/// The same listing from an already computed seed (see [`derive_keypair_from_seed`]).
pub fn derive_range_from_seed(request: &SeedRangeRequest) -> Result<RangeAddresses> {
    let seed = seed_bytes(&request.seed_hex)?;
    range_addresses(
        &seed[..],
        request.base_path.as_deref(),
        &request.path,
        request.limit,
        request.network,
    )
}

fn range_addresses(
    seed: &[u8],
    base_path: Option<&str>,
    path: &str,
    limit: usize,
    network: derive::Network,
) -> Result<RangeAddresses> {
    let limit = limit.clamp(1, RANGE_MAX);
    if !derive::has_bracket(path) {
        return Err(Error::invalid(
            "the path carries no scan range — write type:index in brackets, e.g. m/44'/0'/0'/[0:0;1:0]",
        ));
    }

    let scan = derive::resolve_child_range(base_path, path, limit)?;

    let mut addresses = Vec::with_capacity(scan.points.len());
    for (path_type, index) in scan.points {
        let child = derive::child_path(&scan.base, path_type, index);
        let derived = derive::derive_from_seed(seed, &child, network)?;
        addresses.push(RangeAddress {
            path: derived.path,
            path_type,
            index,
            address: derived.address,
            public_key: derived.public_key,
        });
    }

    Ok(RangeAddresses {
        base: scan.base,
        addresses,
        total: scan.total,
        limit,
    })
}

/// Reads a v1 backup file back — the import side of [`build_backup`].
pub fn import_backup(request: &ImportRequest) -> Result<backup::ImportedBackup> {
    backup::import(&request.json)
}

pub fn build_backup(request: &BackupRequest) -> Result<BackupOutput> {
    let stamp = request.stamp.as_deref().ok_or_else(|| {
        Error::invalid("a backup needs a timestamp — the caller supplies `stamp`")
    })?;
    let created = request.created.as_deref().ok_or_else(|| {
        Error::invalid("a backup needs a creation time — the caller supplies `created`")
    })?;

    let json = backup::build(&backup::BackupRequest {
        mnemonic: request.mnemonic.clone(),
        passphrase: request.passphrase.clone(),
        path: request.path.clone(),
        network: request.network,
        format: request.format,
        created: created.to_string(),
    })?;

    Ok(BackupOutput {
        json,
        file_name: backup::suggested_file_name(stamp, request.format, request.network),
    })
}

#[must_use]
pub fn entropy_estimate(method: entropy::EntropyMethod, payload: &str) -> f64 {
    entropy::estimate_bits(method, payload)
}

/// The whole API behind one JSON-in/JSON-out call — what the browser build exports.
///
/// # Errors
/// Unknown operation, unparsable payload, or any error from the operation itself. The message
/// is the one the UI shows (`Error::Display`), never a panic.
pub fn call(operation: &str, payload: &str) -> std::result::Result<String, String> {
    fn parse<T: for<'de> Deserialize<'de>>(payload: &str) -> std::result::Result<T, String> {
        serde_json::from_str(payload).map_err(|error| format!("invalid request: {error}"))
    }
    fn to_json<T: Serialize>(value: T) -> std::result::Result<String, String> {
        serde_json::to_string(&value).map_err(|error| format!("could not serialise: {error}"))
    }

    match operation {
        "generate" => {
            let request: GenerateRequest = parse(payload)?;
            generate(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "validate" => {
            let request: ValidateRequest = parse(payload)?;
            to_json(validate_request(&request))
        }
        "derive" => {
            let request: DeriveRequest = parse(payload)?;
            derive_keypair(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "derive_from_seed" => {
            let request: SeedDeriveRequest = parse(payload)?;
            derive_keypair_from_seed(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "derive_range" => {
            let request: RangeRequest = parse(payload)?;
            derive_range(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "derive_range_from_seed" => {
            let request: SeedRangeRequest = parse(payload)?;
            derive_range_from_seed(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "derive_ecdh" => {
            let request: ecdh::EcdhRequest = parse(payload)?;
            derive_payment_key(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "derive_ecdh_range" => {
            let request: ecdh::EcdhRangeRequest = parse(payload)?;
            derive_ecdh_range(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "build_backup" => {
            let request: BackupRequest = parse(payload)?;
            build_backup(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "import_backup" => {
            let request: ImportRequest = parse(payload)?;
            import_backup(&request)
                .map_err(|e| e.to_string())
                .and_then(to_json)
        }
        "entropy_estimate" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Request {
                method: entropy::EntropyMethod,
                #[serde(default)]
                payload: String,
            }
            let request: Request = parse(payload)?;
            to_json(entropy_estimate(request.method, &request.payload))
        }
        other => Err(format!(
            "unknown operation '{other}' — one of generate, validate, derive, derive_from_seed, derive_range, derive_range_from_seed, derive_ecdh, derive_ecdh_range, build_backup, import_backup, entropy_estimate"
        )),
    }
}

/// Operations this crate answers, for the UI to check its own wiring.
#[must_use]
pub fn operations() -> &'static [&'static str] {
    &[
        "generate",
        "validate",
        "derive",
        "derive_from_seed",
        "derive_range",
        "derive_range_from_seed",
        "derive_ecdh",
        "derive_ecdh_range",
        "build_backup",
        "import_backup",
        "entropy_estimate",
    ]
}

/// Maps any error of this crate to the string a transport returns.
#[must_use]
pub fn message(error: Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_payload_is_a_readable_error() {
        let error = call("derive", "{not json").unwrap_err();
        assert!(error.starts_with("invalid request:"), "{error}");
    }

    #[test]
    fn an_unknown_operation_names_the_known_ones() {
        let error = call("sign", "{}").unwrap_err();
        assert!(error.contains("unknown operation"));
        assert!(error.contains("derive_ecdh"));
    }

    #[test]
    fn generate_and_derive_round_trip_through_json() {
        let generated = call(
            "generate",
            r#"{"wordCount":12,"entropy":{"source":"system"}}"#,
        )
        .unwrap();
        let generated: serde_json::Value = serde_json::from_str(&generated).unwrap();
        assert_eq!(generated["words"].as_array().unwrap().len(), 12);
        assert_eq!(generated["language"], "english");

        let mnemonic = generated["mnemonic"].as_str().unwrap().to_string();
        let derived = call(
            "derive",
            &format!(r#"{{"mnemonic":"{mnemonic}","path":"m/0'","network":"mainnet"}}"#),
        )
        .unwrap();
        let derived: serde_json::Value = serde_json::from_str(&derived).unwrap();
        assert!(derived["xprv"].as_str().unwrap().starts_with("xprv"));
        assert_eq!(derived["path"], "m/0'/");
        assert_eq!(derived["depth"], 1);
    }

    #[test]
    fn generated_non_english_phrases_are_detected() {
        let generated = generate(&GenerateRequest {
            word_count: 12,
            language: bip39::MnemonicLanguage::French,
            entropy: entropy::EntropyRequest::default(),
        })
        .unwrap();
        let validation = validate(&generated.mnemonic);
        assert!(validation.valid);
        assert_eq!(validation.language, Some(bip39::MnemonicLanguage::French));
    }

    #[test]
    fn validate_never_echoes_the_phrase() {
        let result = validate("abandon abandon about");
        assert!(!result.valid);
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("abandon"));
    }

    #[test]
    fn a_custom_bip39_wordlist_keeps_checksum_validation() {
        let custom_wordlist: Vec<String> = include_str!("../data/english.txt")
            .lines()
            .map(str::to_string)
            .collect();
        let result = validate_request(&ValidateRequest {
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
            custom_wordlist: Some(custom_wordlist),
        });

        assert!(result.valid);
        assert!(result.checksum_verified);
        assert!(result.entropy_hex.is_some());
        assert_eq!(result.language, None);
    }

    #[test]
    fn an_arbitrary_custom_wordlist_allows_derivation_without_claiming_checksum_validity() {
        let words: Vec<String> = (0..12).map(|index| format!("custom{index}")).collect();
        let mnemonic = words.join(" ");
        let result = validate_request(&ValidateRequest {
            mnemonic: mnemonic.clone(),
            custom_wordlist: Some(words.clone()),
        });

        assert!(result.valid);
        assert!(!result.checksum_verified);
        assert!(result.entropy_hex.is_none());

        let unknown_word = mnemonic.replacen("custom0", "outside", 1);
        let result = validate_request(&ValidateRequest {
            mnemonic: unknown_word,
            custom_wordlist: Some(words),
        });
        assert!(!result.valid);
    }

    #[test]
    fn a_custom_phrase_supports_the_bip39_passphrase_derivation() {
        let mnemonic = (0..12)
            .map(|index| format!("custom{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        let base = DeriveRequest {
            mnemonic: mnemonic.clone(),
            passphrase: String::new(),
            path: "m/".to_string(),
            base_path: None,
            bracket_child: false,
            network: derive::Network::Mainnet,
        };
        let with_passphrase = DeriveRequest {
            passphrase: "custom passphrase".to_string(),
            ..base.clone()
        };

        assert_ne!(
            derive_keypair(&base).unwrap().address,
            derive_keypair(&with_passphrase).unwrap().address
        );
    }

    #[test]
    fn validate_dispatch_accepts_custom_wordlists() {
        let response = call(
            "validate",
            r#"{"mnemonic":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about","customWordlist":["abandon","ability"]}"#,
        )
        .unwrap();
        let result: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert!(!result["valid"].as_bool().unwrap());
        assert_eq!(result["checksumVerified"], false);
    }

    #[test]
    fn a_backup_without_a_stamp_is_refused_instead_of_guessing_a_clock() {
        let request = BackupRequest {
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
            passphrase: String::new(),
            path: root_path(),
            network: derive::Network::Mainnet,
            format: backup::ExportFormat::Hd,
            stamp: None,
            created: None,
        };
        assert!(
            build_backup(&request)
                .unwrap_err()
                .to_string()
                .contains("stamp")
        );

        let with_stamp = BackupRequest {
            stamp: Some("2026-01-02T03-04-05".to_string()),
            created: Some("2026-01-02T03:04:05Z".to_string()),
            ..request
        };
        let built = build_backup(&with_stamp).unwrap();
        assert!(built.file_name.contains("2026-01-02T03-04-05"));
        assert!(built.json.contains("2026-01-02T03:04:05Z"));
    }

    #[test]
    fn every_operation_is_dispatched() {
        for operation in operations() {
            let error = call(operation, "{}").unwrap_err();
            assert!(
                !error.contains("unknown operation"),
                "{operation} is not wired: {error}"
            );
        }
    }

    /// The seed-based route is the Zeta dev switch's other half: whatever produced the seed, the
    /// key must be the one the mnemonic route yields. If these diverge, the switch silently shows
    /// a different wallet.
    #[test]
    fn a_seed_derives_the_same_key_as_the_mnemonic() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = bip39::mnemonic_to_seed(phrase, "TREZOR").unwrap();

        let from_mnemonic = derive_keypair(&DeriveRequest {
            mnemonic: phrase.to_string(),
            passphrase: "TREZOR".to_string(),
            path: "m/0'/0/0".to_string(),
            base_path: None,
            bracket_child: false,
            network: derive::Network::Mainnet,
        })
        .unwrap();

        let from_seed = derive_keypair_from_seed(&SeedDeriveRequest {
            seed_hex: hex::encode(seed),
            path: "m/0'/0/0".to_string(),
            base_path: None,
            bracket_child: false,
            network: derive::Network::Mainnet,
        })
        .unwrap();

        assert_eq!(from_seed.xprv, from_mnemonic.xprv);
        assert_eq!(from_seed.address, from_mnemonic.address);
        assert_eq!(
            from_seed.master_fingerprint,
            from_mnemonic.master_fingerprint
        );
    }

    #[test]
    fn a_range_from_a_seed_matches_the_mnemonic_route() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = bip39::mnemonic_to_seed(phrase, "").unwrap();
        let path = "m/44'/0'/0'/[0:0-2;1:0]";

        let from_mnemonic = derive_range(&RangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: path.to_string(),
            base_path: None,
            network: derive::Network::Mainnet,
            limit: 20,
        })
        .unwrap();
        let from_seed = derive_range_from_seed(&SeedRangeRequest {
            seed_hex: hex::encode(seed),
            path: path.to_string(),
            base_path: None,
            network: derive::Network::Mainnet,
            limit: 20,
        })
        .unwrap();

        assert_eq!(from_seed.addresses.len(), from_mnemonic.addresses.len());
        for (a, b) in from_seed.addresses.iter().zip(&from_mnemonic.addresses) {
            assert_eq!(a.path, b.path);
            assert_eq!(a.address, b.address);
        }
    }

    /// A seed of the wrong size is the one mistake a second backend can make. Padding or hashing
    /// it would produce a valid-looking wallet for a seed nobody has.
    #[test]
    fn a_seed_of_the_wrong_length_is_refused() {
        let error = derive_keypair_from_seed(&SeedDeriveRequest {
            seed_hex: "00".repeat(32),
            path: "m/".to_string(),
            base_path: None,
            bracket_child: false,
            network: derive::Network::Mainnet,
        })
        .unwrap_err();
        assert!(error.to_string().contains("64 bytes"), "{error}");

        let error = derive_keypair_from_seed(&SeedDeriveRequest {
            seed_hex: "zz".to_string(),
            path: "m/".to_string(),
            base_path: None,
            bracket_child: false,
            network: derive::Network::Mainnet,
        })
        .unwrap_err();
        assert!(error.to_string().contains("not valid hex"), "{error}");
    }

    /// The same numbers `tests/check-wasm-parity.mjs` pins against the browser artefact.
    ///
    /// Both sides use the official BRC-42 counterparty key, so this is the vector that keeps the
    /// desktop build and the `.wasm` from drifting apart without anyone noticing.
    #[test]
    fn the_payment_key_is_pinned_in_both_transports() {
        let request = ecdh::EcdhRequest {
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
                .to_string(),
            passphrase: String::new(),
            path: "m/1'/1'".to_string(),
            network: derive::Network::Mainnet,
            counterparty_public_key:
                "033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1"
                    .to_string(),
            security_level: 2,
            protocol_id: "3241645161d8".to_string(),
            prefix: "abc".to_string(),
            suffix: "0".to_string(),
            random: String::new(),
            invoice_format: ecdh::InvoiceFormat::Brc29,
        };

        let derived = derive_payment_key(&request).unwrap();
        assert_eq!(derived.invoice, "2-3241645161d8-abc 0");
        assert_eq!(derived.address, "1D4PA58bKBkrzLX22zeDPf4taLqpMtkwGm");
        assert_eq!(
            derived.private_key_wif,
            "L2dX6m6puT4tmKkjh6KK7idgcTxNnEPn7YXjnhy2P371ufE5Q1oQ"
        );
    }

    /// The range listing must be the same addresses as one-by-one derivation, and its first row
    /// must be the key the bracket field itself shows.
    #[test]
    fn a_range_lists_the_addresses_of_its_scan_points() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let request = RangeRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/44'/0'/0'/[0:0-2;1:0]".to_string(),
            base_path: None,
            network: derive::Network::Mainnet,
            limit: 20,
        };

        let listed = derive_range(&request).unwrap();
        assert_eq!(listed.base, "m/44'/0'/0'/");
        assert_eq!(listed.total, 4);
        assert_eq!(listed.addresses.len(), 4);
        assert_eq!(listed.addresses[0].path, "m/44'/0'/0'/0/0/");
        assert_eq!(
            listed
                .addresses
                .iter()
                .map(|entry| (entry.path_type, entry.index))
                .collect::<Vec<_>>(),
            vec![(0, 0), (0, 1), (0, 2), (1, 0)]
        );

        // The first row is exactly the single-key derivation of the bracket field …
        let single = derive_keypair(&DeriveRequest {
            mnemonic: phrase.to_string(),
            passphrase: String::new(),
            path: "m/44'/0'/0'/[0:0-2;1:0]".to_string(),
            base_path: None,
            bracket_child: true,
            network: derive::Network::Mainnet,
        })
        .unwrap();
        assert_eq!(listed.addresses[0].address, single.address);
        assert_eq!(listed.addresses[0].public_key, single.public_key);

        // … and every row is the address of its own path.
        for entry in &listed.addresses {
            let one = derive_keypair(&DeriveRequest {
                mnemonic: phrase.to_string(),
                passphrase: String::new(),
                path: entry.path.clone(),
                base_path: None,
                bracket_child: false,
                network: derive::Network::Mainnet,
            })
            .unwrap();
            assert_eq!(entry.address, one.address, "{}", entry.path);
        }

        // The cap is the caller's, the count stays honest.
        let capped = RangeRequest {
            limit: 2,
            ..request
        };
        let limited = derive_range(&capped).unwrap();
        assert_eq!(limited.addresses.len(), 2);
        assert_eq!(limited.total, 4);
        assert_eq!(limited.limit, 2);

        // A path without a range is refused instead of inventing a one-row list.
        assert!(
            derive_range(&RangeRequest {
                path: "m/44'/0'/0'".to_string(),
                ..capped
            })
            .is_err()
        );
    }
}
