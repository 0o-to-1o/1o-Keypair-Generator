//! The `vault` export — a **report**, not a backup.
//!
//! `0o.card-backup` is what a wallet imports: card fields, an `xprv`, a bracket path. It is precise
//! and short, which makes it hard to read for anyone who is not that wallet — a person auditing a
//! key, or a language model asked to explain one. `0o.vault` writes the same material down in named
//! steps: phrase → seed → path → public key → address, with a `read_me` block that says what each
//! part means and what must never leave the machine.
//!
//! Nothing is derived twice: the numbers come from the same [`derive`](crate::derive) calls the card
//! backup uses, so the two files cannot disagree about an address.

use crate::backup::BackupRequest;
use crate::bip39::normalize_mnemonic;
use crate::derive;
use crate::{Error, Result};
use serde_json::{Value, json};

/// The container identifier of a vault file.
pub const SCHEMA: &str = "0o.vault";
/// The only version this app writes.
pub const VERSION: u32 = 1;

/// Builds the JSON text (pretty-printed, 2 spaces — the same shape as the card backup).
pub fn build(request: &BackupRequest) -> Result<String> {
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
    let master = derive::master(&mnemonic, &request.passphrase, request.network)?;
    let wif = derive::wif_for(
        &*derive::derive_identity_secret(
            &mnemonic,
            &request.passphrase,
            &request.path,
            request.network,
        )?,
        request.network,
    )?;

    let words: Vec<&str> = mnemonic.split(' ').collect();
    // `[fingerprint/44'/0'/0'/0/0]` — the way wallets name a key when cards from several seeds meet.
    // At the root there is no path to append, so the fingerprint alone is the origin.
    let relative = derived.path.trim_start_matches("m/").trim_end_matches('/');
    let key_origin = if relative.is_empty() {
        format!("[{}]", master.fingerprint)
    } else {
        format!("[{}/{}]", master.fingerprint, relative)
    };
    // `derive` normalises with a trailing slash (`m/44'/0'/0'/0/0/`); written out for a reader,
    // the path ends at its last index.
    let path = if relative.is_empty() {
        "m/".to_string()
    } else {
        format!("m/{relative}")
    };

    let mut mnemonic_block = json!({
        "standard": "BIP-39",
        "language": "english",
        "word_count": words.len(),
        "words": words,
        "phrase": mnemonic,
        "passphrase": { "used": !request.passphrase.is_empty() },
    });
    if !request.passphrase.is_empty() {
        // The passphrase itself is never written — only that there is one. Without it the phrase
        // above leads to a different key, which is the whole point of a BIP-39 passphrase.
        mnemonic_block["passphrase"]["withheld"] =
            Value::String("a BIP-39 passphrase was used and is not written here".to_string());
    }

    let document = json!({
        "schema": SCHEMA,
        "version": VERSION,
        "created": request.created,
        "network": request.network.as_str(),
        "read_me": {
            "what": "One Bitcoin SV keypair, written out in named steps: phrase → seed → derivation path → public key → address.",
            "written_by": format!("0o-keypair-generator {}", crate::VERSION),
            "restore": format!(
                "This file is a report. A wallet restores from the {}|HD file, not from this one — the numbers here are for reading, checking and explaining.",
                crate::backup::SCHEMA
            ),
            "secret": "`mnemonic.phrase`, `key.*` and `master.*` are private: whoever reads them owns the coins.",
            "format": "All hex is lower case without a prefix; `public_key` is a 33-byte compressed key.",
        },
        "mnemonic": mnemonic_block,
        "derivation": {
            "standard": "BIP-32",
            "path": path,
            "depth": derived.depth,
            "master_fingerprint": derived.master_fingerprint,
            "key_origin": key_origin,
        },
        "address": {
            "type": "P2PKH",
            "network": request.network.as_str(),
            "address": derived.address,
            "public_key": derived.public_key,
        },
        "key": {
            "xprv": derived.xprv,
            "xpub": derived.xpub,
            "wif": wif,
        },
        "master": {
            "xprv": master.xprv,
            "xpub": master.xpub,
            "wif": master.wif,
            "public_key": master.public_key,
        },
    });

    serde_json::to_string_pretty(&document).map_err(|error| Error::Crypto(error.to_string()))
}

/// Whether a text claims to be a vault file — used for the message an importer shows.
pub fn is_vault(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|value| {
            value
                .get("schema")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .is_some_and(|schema| schema == SCHEMA)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{self, ExportFormat};
    use crate::derive::Network;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn request(format: ExportFormat) -> BackupRequest {
        BackupRequest {
            mnemonic: PHRASE.to_string(),
            passphrase: String::new(),
            // The master: the values below are the published BIP-39/BIP-32 reference vector
            // (`derive::tests::the_reference_phrase_yields_the_reference_keys`), not a snapshot.
            path: "m/".to_string(),
            network: Network::Mainnet,
            format,
            created: "2026-12-03T12:00:00Z".to_string(),
        }
    }

    fn document(text: &str) -> Value {
        serde_json::from_str(text).expect("valid JSON")
    }

    #[test]
    fn describes_the_same_key_the_card_backup_carries() {
        let text = build(&request(ExportFormat::Vault)).unwrap();
        let doc = document(&text);

        assert_eq!(doc["schema"], SCHEMA);
        assert_eq!(doc["version"], VERSION);
        assert_eq!(doc["network"], "mainnet");
        assert_eq!(
            doc["address"]["address"],
            "1BZ9j3F7m4H1RPyeDp5iFwpR31SB6zrs19"
        );
        assert_eq!(
            doc["address"]["public_key"],
            "03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494"
        );
        assert_eq!(doc["derivation"]["path"], "m/");
        assert_eq!(doc["derivation"]["depth"], 0);
        assert_eq!(doc["derivation"]["key_origin"], "[73c5da0a]");
        assert_eq!(
            doc["master"]["wif"],
            "Kx2nc8CerNfcsutaet3rPwVtxQvXuQTYxw1mSsfFHsWExJ9xVpLf"
        );

        // Same numbers as the importable file — a reader must not have to trust two sources.
        let card = document(&backup::build(&request(ExportFormat::Hd)).unwrap());
        assert_eq!(
            doc["master"]["xprv"],
            card["identifier"]["m_extended_privkey"]
        );
        assert_eq!(
            doc["master"]["public_key"],
            card["identifier"]["m_extended_publickey"]
        );
        assert_eq!(doc["created"], card["created"]);
        assert_eq!(doc["network"], card["network"]);
    }

    #[test]
    fn names_a_derived_key_by_its_origin() {
        let mut bip44 = request(ExportFormat::Vault);
        bip44.path = "m/44'/0'/0'/0/0".to_string();
        let doc = document(&build(&bip44).unwrap());

        // The first mainnet account of the all-`abandon` phrase — a widely published BIP-44 vector,
        // so this is a cross-check of the path handling and not of our own output.
        assert_eq!(
            doc["address"]["address"],
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
        );
        assert_eq!(doc["derivation"]["key_origin"], "[73c5da0a/44'/0'/0'/0/0]");
        assert_eq!(doc["derivation"]["path"], "m/44'/0'/0'/0/0");
        assert_eq!(doc["derivation"]["depth"], 5);
    }

    #[test]
    fn lists_the_words_and_rebuilds_the_phrase() {
        let doc = document(&build(&request(ExportFormat::Vault)).unwrap());
        let words: Vec<&str> = doc["mnemonic"]["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|word| word.as_str().unwrap())
            .collect();

        assert_eq!(words.len(), 12);
        assert_eq!(doc["mnemonic"]["word_count"], 12);
        assert_eq!(words.join(" "), doc["mnemonic"]["phrase"].as_str().unwrap());
        assert_eq!(words.join(" "), PHRASE);
    }

    #[test]
    fn never_writes_the_passphrase() {
        let mut with_passphrase = request(ExportFormat::Vault);
        with_passphrase.passphrase = "correct horse battery staple".to_string();
        let text = build(&with_passphrase).unwrap();

        assert!(!text.contains("correct horse"));
        let doc = document(&text);
        assert_eq!(doc["mnemonic"]["passphrase"]["used"], true);
        assert!(doc["mnemonic"]["passphrase"]["withheld"].is_string());
        // A passphrase changes the key — the same phrase without one is a different address.
        assert_ne!(
            doc["address"]["address"],
            document(&build(&request(ExportFormat::Vault)).unwrap())["address"]["address"]
        );
    }

    #[test]
    fn refuses_an_empty_phrase() {
        let mut empty = request(ExportFormat::Vault);
        empty.mnemonic = "   ".to_string();
        assert!(build(&empty).is_err());
    }

    #[test]
    fn recognises_its_own_files() {
        assert!(is_vault(&build(&request(ExportFormat::Vault)).unwrap()));
        assert!(!is_vault(
            &backup::build(&request(ExportFormat::Hd)).unwrap()
        ));
        assert!(!is_vault("not json"));
    }
}
