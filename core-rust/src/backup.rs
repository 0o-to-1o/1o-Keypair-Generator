//! The exported JSON file.
//!
//! Format: `0o.card-backup` **v1** — the same file the 0o wallet imports (`0o-frontend`,
//! `native-home` drop area). Writing the wallet's own format means a keypair generated here
//! can be restored by the wallet without a conversion step, and the file is self-describing
//! (`schema`, `version`, `created`, `network`).
//!
//! Two variants, chosen by [`ExportFormat`]:
//! * `HD` — the derived **xprv** plus the mnemonic and the master key, i.e. a full backup.
//! * `NON-HD` — the derived **xpub** only, no mnemonic, no private material (watch-only).

use crate::bip39::normalize_mnemonic;
use crate::derive::{self, Network};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// What goes into the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportFormat {
    #[serde(rename = "HD")]
    Hd,
    #[serde(rename = "NON-HD")]
    NonHd,
    /// The vault report (`0o.vault`) — same material, named steps, written for reading and
    /// explaining rather than for importing. See [`crate::vault`].
    #[serde(rename = "vault")]
    Vault,
}

impl Default for ExportFormat {
    fn default() -> Self {
        ExportFormat::Hd
    }
}

impl ExportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            ExportFormat::Hd => "HD",
            ExportFormat::NonHd => "NON-HD",
            ExportFormat::Vault => "vault",
        }
    }
}

/// Everything needed to build the file.
#[derive(Debug, Clone)]
pub struct BackupRequest {
    pub mnemonic: String,
    /// The BIP-39 passphrase in clear — needed to derive, **never** written to the file.
    pub passphrase: String,
    pub path: String,
    pub network: Network,
    pub format: ExportFormat,
    /// RFC-3339 timestamp for the `created` field.
    ///
    /// Supplied by the caller: this crate reads no clock, so the browser build and the desktop
    /// shell behave alike (and a test can pin the value).
    pub created: String,
}

/// Builds the JSON text (pretty-printed, 2 spaces — the wallet writes it the same way).
pub fn build(request: &BackupRequest) -> Result<String> {
    // The vault is a different document, not a variant of this one.
    if request.format == ExportFormat::Vault {
        return crate::vault::build(request);
    }

    let mnemonic = normalize_mnemonic(&request.mnemonic);
    if mnemonic.is_empty() {
        return Err(Error::invalid(
            "there is no mnemonic to export — generate or paste one first",
        ));
    }

    let derived = derive::derive(
        &mnemonic,
        &request.passphrase,
        &request.path,
        request.network,
    )?;
    // The bracket describes which child indices a wallet scans for addresses. A generator
    // derives one key, but writing the bracket keeps the card readable by the wallet as the
    // root of an HD card instead of a single stray key.
    let root_with_slash = format!("{}/", derived.path.trim_end_matches('/'));
    let extended_derivation = format!("{root_with_slash}[0:0;1:0]");

    let key_string = match request.format {
        ExportFormat::NonHd => derived.xpub.clone(),
        // `Vault` returned above — this arm only keeps the match exhaustive.
        ExportFormat::Hd | ExportFormat::Vault => derived.xprv.clone(),
    };

    let mut document = json!({
        "schema": "0o.card-backup",
        "version": 1,
        "created": request.created,
        "network": request.network.as_str(),
        "format": request.format.as_str(),
        "generator": {
            "name": "0o-keypair-generator",
            "version": crate::VERSION,
        },
        "cards": {
            "backup": {
                "card_id": "TBA",
                "cardkey": "backup",
                "cardname": "",
                "extended_derivationpath": extended_derivation,
                "paymail": "",
                "extended_children": [{
                    "key_string": key_string,
                    "currency": "BSV",
                    "extended_path": extended_derivation,
                }],
                "notes": "",
            }
        },
    });

    if request.format == ExportFormat::Hd {
        let master = derive::master(&mnemonic, &request.passphrase, request.network)?;
        let mut identifier = json!({
            "mnemonic": mnemonic,
            "m_extended_privkey": master.xprv,
            "m_wif": master.wif,
            "m_extended_publickey": master.public_key,
        });
        // The wallet writes this placeholder instead of the passphrase itself. Keep the
        // wording so an importer that looks for the key behaves the same.
        if !request.passphrase.is_empty() {
            identifier["passphrase"] = Value::String("some passphrase was used".to_string());
        }
        document["identifier"] = identifier;
    }

    serde_json::to_string_pretty(&document).map_err(|error| Error::Crypto(error.to_string()))
}

/// A file name that survives Windows, macOS and Android: no `:` (illegal on Windows), no
/// spaces around separators, sortable timestamp.
pub fn suggested_file_name(timestamp: &str, format: ExportFormat, network: Network) -> String {
    format!(
        "0o-keypair-{}-{}-{}.json",
        format.as_str(),
        network.as_str(),
        timestamp
    )
}

// ── reading a file back ─────────────────────────────────────────────────────

/// The container identifier a v1 file carries.
pub const SCHEMA: &str = "0o.card-backup";
/// The only version this app writes and reads.
pub const VERSION: u32 = 1;

/// What an imported file says about itself, plus the material needed to restore it.
///
/// The summary fields hold **no** key material — that is the rule the wallet's reader follows
/// too (`browser-studio/native-home-backup.ts`). The two exceptions are [`Self::mnemonic`] and
/// [`Self::key_string`], which exist because this app has to *derive* from what it imports; the
/// UI never logs or renders them beyond the word grid and the copy buttons it already has.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedBackup {
    pub schema: String,
    pub version: u32,
    pub created: Option<String>,
    pub network: Network,
    pub format: ExportFormat,
    /// The cardkeys in the file (`cards` is an object keyed by cardkey).
    pub card_keys: Vec<String>,
    pub card_name: String,
    pub paymail: String,
    /// `extended_derivationpath` as written — brackets included (`m/44'/0'/0'/[0:0;1:0]`).
    pub derivation_path: Option<String>,
    /// The same path as one the form can use (`m/44'/0'/0'/`), brackets stripped.
    pub path: Option<String>,
    pub child_count: usize,
    pub has_mnemonic: bool,
    pub has_extended_private_key: bool,
    /// `identifier.mnemonic` — **secret**, `None` in a watch-only file. This is what fills the
    /// word grid.
    pub mnemonic: Option<String>,
    /// `extended_children[0].key_string` — an xprv in an HD file, an xpub in a NON-HD one.
    pub key_string: Option<String>,
    /// `true` when `key_string` is private material (an `xprv`/`tprv`).
    pub key_is_private: bool,
    /// Sentences for the UI — what the file is and what it means for its holder.
    pub warnings: Vec<String>,
}

/// `Some` for a non-empty string, so callers never juggle `""` and `null`.
fn text(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// A key string the wallet may write with a leading `[label]` — stripped before use.
fn key_string_of(child: &Value) -> Option<String> {
    let raw = child.as_object().and_then(|map| text(map, "key_string"))?;
    let without_label = match (raw.find(']'), raw.starts_with('[')) {
        (Some(close), true) => raw[close + 1..].trim().to_string(),
        _ => raw,
    };
    Some(without_label).filter(|value| !value.is_empty())
}

/// Network from the file, else from the keys (`t…` = testnet), else mainnet.
fn network_of(map: &serde_json::Map<String, Value>, keys: &[String]) -> (Network, bool) {
    match map
        .get("network")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_ascii_lowercase())
    {
        Some(name) if name == "mainnet" => (Network::Mainnet, true),
        Some(name) if name == "testnet" => (Network::Testnet, true),
        _ => {
            // A testnet xprv/xpub starts with `t` — the same rule the wallet uses.
            let testnet = !keys.is_empty() && keys.iter().all(|key| key.starts_with('t'));
            (
                if testnet {
                    Network::Testnet
                } else {
                    Network::Mainnet
                },
                false,
            )
        }
    }
}

/// Reads a v1 backup: validates the container, then describes it and hands back what restores it.
///
/// The order is the documented one — JSON syntax, `schema`, `version`, `cards`, `format` — and
/// each step has its own sentence, because "broken" and "too new" mean very different things to
/// whoever holds the file.
pub fn import(text_input: &str) -> Result<ImportedBackup> {
    let trimmed = text_input.trim();
    if trimmed.is_empty() {
        return Err(Error::invalid("the file is empty"));
    }

    let document: Value = serde_json::from_str(trimmed)
        .map_err(|error| Error::invalid(format!("not valid JSON: {error}")))?;
    let map = document
        .as_object()
        .ok_or_else(|| Error::invalid("the file does not contain a JSON object"))?;

    match text(map, "schema").as_deref() {
        Some(SCHEMA) => {}
        // A vault is a report, not a backup: say so instead of "unknown file kind", because the
        // holder is one export away from a file that does restore.
        Some(crate::vault::SCHEMA) => {
            return Err(Error::invalid(
                "this is a vault report (\"0o.vault\") — it describes a key but does not restore one. Export the HD format and import that file.",
            ));
        }
        Some(other) => {
            return Err(Error::invalid(format!(
                "unknown file kind (schema: \"{other}\") — expected \"{SCHEMA}\""
            )));
        }
        None => {
            return Err(Error::invalid(format!(
                "this is not a backup — the \"schema\" field is missing (expected \"{SCHEMA}\")"
            )));
        }
    }

    let version = match map.get("version") {
        None | Some(Value::Null) => {
            return Err(Error::invalid(format!(
                "missing version — this app reads v{VERSION} backups"
            )));
        }
        Some(value) => value
            .as_u64()
            .ok_or_else(|| Error::invalid(format!("invalid version value ({value})")))?,
    };
    if version != u64::from(VERSION) {
        return Err(Error::invalid(format!(
            "unsupported version v{version} — this app reads v{VERSION}"
        )));
    }

    let cards = map
        .get("cards")
        .and_then(Value::as_object)
        .filter(|cards| !cards.is_empty())
        .ok_or_else(|| {
            Error::invalid("the backup contains no cards (field \"cards\" is missing or empty)")
        })?;

    let declared_format = text(map, "format");
    if let Some(name) = declared_format.as_deref() {
        if name != "HD" && name != "NON-HD" {
            return Err(Error::invalid(format!(
                "unknown format \"{name}\" — expected \"HD\" or \"NON-HD\""
            )));
        }
    }

    let card_keys: Vec<String> = cards.keys().cloned().collect();
    let first = cards
        .values()
        .next()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let children: Vec<&Value> = first
        .get("extended_children")
        .and_then(Value::as_array)
        .map(|entries| entries.iter().collect())
        .unwrap_or_default();
    let card_keys_strings: Vec<String> = children
        .iter()
        .filter_map(|child| key_string_of(child))
        .collect();

    let identifier = map.get("identifier").and_then(Value::as_object);
    let mnemonic = identifier
        .and_then(|fields| text(fields, "mnemonic"))
        .map(|phrase| normalize_mnemonic(&phrase))
        .filter(|phrase| !phrase.is_empty());
    let has_extended_private_key = identifier
        .and_then(|fields| text(fields, "m_extended_privkey"))
        .is_some();

    // `format` decides what the file promises; the content decides whether it keeps the promise.
    let format = match declared_format.as_deref() {
        Some("HD") => ExportFormat::Hd,
        Some("NON-HD") => ExportFormat::NonHd,
        _ if mnemonic.is_some() || has_extended_private_key => ExportFormat::Hd,
        _ => ExportFormat::NonHd,
    };

    let derivation_path = text(&first, "extended_derivationpath");
    // The form needs a plain path; the bracket describes a scan range and is rebuilt there.
    let path = match derivation_path.as_deref() {
        Some(declared) => Some(derive::normalize_path(declared)?),
        None => None,
    };

    let key_string = children.first().and_then(|child| key_string_of(child));
    let key_is_private = key_string
        .as_deref()
        .is_some_and(|key| key.starts_with("xprv") || key.starts_with("tprv"));
    let (network, network_named) = network_of(map, &card_keys_strings);

    let mut warnings = Vec::new();
    if !network_named {
        warnings.push(
            "no \"network\" field — taken from the key prefix (t… = testnet, x… = mainnet)"
                .to_string(),
        );
    }
    match (&mnemonic, format) {
        (Some(_), _) => warnings.push(
            "contains a master mnemonic: it restores the whole wallet — never share or upload this file"
                .to_string(),
        ),
        (None, ExportFormat::NonHd) => warnings.push(
            "watch-only: no mnemonic and no private key — the file can show addresses but cannot sign"
                .to_string(),
        ),
        (None, ExportFormat::Hd) => warnings.push(
            "declared HD but carries no mnemonic — the private key in it is the only way to spend"
                .to_string(),
        ),
        // An import never reaches this arm: a vault is refused before the summary is built.
        (None, ExportFormat::Vault) => {}
    }
    if format == ExportFormat::Hd || key_is_private {
        warnings.push(
            "the key in `extended_children[].key_string` is an xprv — treat this file like cash"
                .to_string(),
        );
    }

    Ok(ImportedBackup {
        schema: SCHEMA.to_string(),
        version: VERSION,
        created: text(map, "created"),
        network,
        format,
        card_keys,
        card_name: text(&first, "cardname").unwrap_or_default(),
        paymail: text(&first, "paymail").unwrap_or_default(),
        derivation_path,
        path,
        child_count: children.len(),
        has_mnemonic: mnemonic.is_some(),
        has_extended_private_key,
        mnemonic,
        key_string,
        key_is_private,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(format: ExportFormat) -> BackupRequest {
        BackupRequest {
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
                .to_string(),
            passphrase: String::new(),
            path: "m/".to_string(),
            network: Network::Mainnet,
            format,
            created: "2026-01-02T03:04:05Z".to_string(),
        }
    }

    #[test]
    fn hd_contains_private_material() {
        let json = build(&request(ExportFormat::Hd)).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();

        assert_eq!(value["schema"], "0o.card-backup");
        assert_eq!(value["version"], 1);
        assert_eq!(value["format"], "HD");
        assert_eq!(value["network"], "mainnet");
        assert_eq!(value["cards"]["backup"]["cardkey"], "backup");
        assert_eq!(
            value["cards"]["backup"]["extended_derivationpath"],
            "m/[0:0;1:0]"
        );
        assert!(
            value["cards"]["backup"]["extended_children"][0]["key_string"]
                .as_str()
                .unwrap()
                .starts_with("xprv")
        );
        assert_eq!(
            value["identifier"]["mnemonic"],
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        assert!(
            value["identifier"]["m_wif"]
                .as_str()
                .unwrap()
                .starts_with('L')
                || value["identifier"]["m_wif"]
                    .as_str()
                    .unwrap()
                    .starts_with('K')
        );
        assert!(value.get("generator").is_some());
    }

    #[test]
    fn non_hd_contains_no_secret_at_all() {
        let json = build(&request(ExportFormat::NonHd)).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();

        assert_eq!(value["format"], "NON-HD");
        assert!(
            value["cards"]["backup"]["extended_children"][0]["key_string"]
                .as_str()
                .unwrap()
                .starts_with("xpub")
        );
        // This is the promise of the format: a watch-only file must not carry a seed or an xprv.
        for forbidden in ["xprv", "tprv", "abandon"] {
            assert!(
                !json.contains(forbidden),
                "NON-HD export contains '{forbidden}'"
            );
        }
        assert!(value.get("identifier").is_none());
    }

    #[test]
    fn passphrase_is_redacted_but_announced() {
        let mut with_passphrase = request(ExportFormat::Hd);
        with_passphrase.passphrase = "TREZOR".to_string();
        let json = build(&with_passphrase).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["identifier"]["passphrase"],
            "some passphrase was used"
        );
        // The passphrase itself must never be written — only the fact that one was used.
        assert!(
            !json.contains("TREZOR"),
            "the passphrase leaked into the file"
        );
        // …and the keys must be the ones derived *with* it.
        let with =
            derive::derive(&with_passphrase.mnemonic, "TREZOR", "m/", Network::Mainnet).unwrap();
        assert_eq!(
            value["cards"]["backup"]["extended_children"][0]["key_string"],
            with.xprv
        );
    }

    #[test]
    fn the_path_keeps_its_trailing_slash_before_the_bracket() {
        let mut nested = request(ExportFormat::Hd);
        nested.path = "m/0'/1/".to_string();
        let value: Value = serde_json::from_str(&build(&nested).unwrap()).unwrap();
        assert_eq!(
            value["cards"]["backup"]["extended_derivationpath"],
            "m/0'/1/[0:0;1:0]"
        );
    }

    #[test]
    fn testnet_is_named_and_encoded_correctly() {
        let mut testnet = request(ExportFormat::Hd);
        testnet.network = Network::Testnet;
        let value: Value = serde_json::from_str(&build(&testnet).unwrap()).unwrap();
        assert_eq!(value["network"], "testnet");
        assert!(
            value["cards"]["backup"]["extended_children"][0]["key_string"]
                .as_str()
                .unwrap()
                .starts_with("tprv")
        );
    }

    #[test]
    fn an_empty_mnemonic_is_refused_with_a_readable_message() {
        let mut empty = request(ExportFormat::Hd);
        empty.mnemonic = "   ".to_string();
        let error = build(&empty).unwrap_err().to_string();
        assert!(error.contains("no mnemonic"), "unexpected error: {error}");
    }

    #[test]
    fn file_names_have_no_colon_and_name_the_variant() {
        let name =
            suggested_file_name("2026-10-17T10-00-00", ExportFormat::NonHd, Network::Testnet);
        assert_eq!(name, "0o-keypair-NON-HD-testnet-2026-10-17T10-00-00.json");
        assert!(!name.contains(':'));
    }

    // ── reading ─────────────────────────────────────────────────────────────

    /// What we write, we must read back — bit for bit the same keys.
    #[test]
    fn an_exported_file_imports_to_the_same_card() {
        let mut source = request(ExportFormat::Hd);
        source.path = "m/0/0/".to_string();
        let json = build(&source).unwrap();

        let imported = import(&json).unwrap();
        assert_eq!(imported.format, ExportFormat::Hd);
        assert_eq!(imported.network, Network::Mainnet);
        assert_eq!(imported.card_keys, vec!["backup"]);
        assert_eq!(imported.child_count, 1);
        assert!(imported.has_mnemonic);
        assert!(imported.has_extended_private_key);
        assert_eq!(imported.mnemonic.as_deref(), Some(source.mnemonic.as_str()));
        // The form gets a plain path; the bracket stays in `derivation_path`.
        assert_eq!(imported.path.as_deref(), Some("m/0/0/"));
        assert_eq!(imported.derivation_path.as_deref(), Some("m/0/0/[0:0;1:0]"));
        assert!(imported.key_is_private);
        assert!(imported.key_string.as_deref().unwrap().starts_with("xprv"));

        // The restored phrase derives exactly the key the file carries.
        let derived = derive::derive(
            &imported.mnemonic.unwrap(),
            "",
            imported.path.as_deref().unwrap(),
            imported.network,
        )
        .unwrap();
        assert_eq!(imported.key_string.as_deref(), Some(derived.xprv.as_str()));
    }

    #[test]
    fn a_watch_only_file_imports_without_secrets() {
        let json = build(&request(ExportFormat::NonHd)).unwrap();
        let imported = import(&json).unwrap();

        assert_eq!(imported.format, ExportFormat::NonHd);
        assert!(!imported.has_mnemonic);
        assert!(!imported.has_extended_private_key);
        assert!(imported.mnemonic.is_none());
        assert!(!imported.key_is_private);
        assert!(imported.key_string.as_deref().unwrap().starts_with("xpub"));
        assert!(
            imported
                .warnings
                .iter()
                .any(|warning| warning.contains("watch-only")),
            "{:?}",
            imported.warnings
        );
    }

    #[test]
    fn a_broken_or_foreign_file_is_refused_with_a_sentence() {
        assert!(import("").unwrap_err().to_string().contains("empty"));
        assert!(import("   ").unwrap_err().to_string().contains("empty"));
        assert!(
            import("{not json")
                .unwrap_err()
                .to_string()
                .contains("not valid JSON")
        );
        assert!(
            import("[1, 2]")
                .unwrap_err()
                .to_string()
                .contains("JSON object")
        );
        // A stray JSON file is not a backup.
        assert!(
            import(r#"{"hello": "world"}"#)
                .unwrap_err()
                .to_string()
                .contains("schema")
        );
        assert!(
            import(r#"{"schema": "other.thing", "version": 1, "cards": {"a": {}}}"#)
                .unwrap_err()
                .to_string()
                .contains("unknown file kind")
        );
        // Missing version is the pre-v1 format — named as such, not guessed.
        assert!(
            import(r#"{"schema": "0o.card-backup", "cards": {"a": {}}}"#)
                .unwrap_err()
                .to_string()
                .contains("missing version")
        );
        assert!(
            import(r#"{"schema": "0o.card-backup", "version": 2, "cards": {"a": {}}}"#)
                .unwrap_err()
                .to_string()
                .contains("v2")
        );
        assert!(
            import(r#"{"schema": "0o.card-backup", "version": 1, "cards": {}}"#)
                .unwrap_err()
                .to_string()
                .contains("no cards")
        );
        assert!(
            import(r#"{"schema": "0o.card-backup", "version": 1, "format": "WATCH", "cards": {"a": {}}}"#)
                .unwrap_err()
                .to_string()
                .contains("unknown format")
        );
    }

    /// A testnet file without a `network` field is recognised by its `t…` keys.
    #[test]
    fn the_network_falls_back_to_the_key_prefix() {
        let mut testnet = request(ExportFormat::NonHd);
        testnet.network = Network::Testnet;
        let mut value: Value = serde_json::from_str(&build(&testnet).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("network");

        let imported = import(&value.to_string()).unwrap();
        assert_eq!(imported.network, Network::Testnet);
        assert!(
            imported
                .warnings
                .iter()
                .any(|warning| warning.contains("no \"network\" field")),
            "{:?}",
            imported.warnings
        );
    }

    /// 0o writes a `[label]` in front of a key string in some cards; it is not part of the key.
    #[test]
    fn a_labelled_key_string_loses_its_label() {
        let mut value: Value =
            serde_json::from_str(&build(&request(ExportFormat::NonHd)).unwrap()).unwrap();
        let child = &mut value["cards"]["backup"]["extended_children"][0];
        let key = child["key_string"].as_str().unwrap().to_string();
        child["key_string"] = Value::String(format!("[m/0/0]{key}"));

        let imported = import(&value.to_string()).unwrap();
        assert_eq!(imported.key_string.as_deref(), Some(key.as_str()));
        assert!(!imported.key_is_private);
    }
}
