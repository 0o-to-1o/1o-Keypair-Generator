//! One command: key + path + index → the address of that slot.
//!
//! ```text
//! cargo run -q -p keypair-generator-core --example ecdh_address -- \
//!   --key-file <path> --path "m/1'/6'" --index 3 --chain galaxy-testnet \
//!   --counterparty 03… --prefix "0o-to-1o/subscription"
//! ```
//!
//! Two addresses live at every slot, and the order between them matters:
//!
//! 1. **The BIP-32 address** at `<profile>/<index>` — in the 0o flow `m/1'/6'/<index>` (profile
//!    `galaxy-gaming`). Plain BIP-32, no counterparty needed. It is the **nonce**: the number that
//!    names the payment, and the Galaxy-Testnet rewards pay straight to it (index = block height).
//! 2. **The ECDH address**, derived *from* that BIP-32 address **as its nonce** — BRC-42/BRC-29:
//!    `identity + HMAC(shared secret, invoice)`. It needs the counterparty's public key and the
//!    invoice, so it is opt-in (`--counterparty` + `--prefix`).
//!
//! **Which encoding the BIP-32 address is shown in is still open** (`1…` mainnet vs `m…`/`n…`
//! testnet for the same hash160 — a decision, not a detail: it is what a user copies). This tool
//! therefore prints **both** encodings side by side and does not have to change when the decision
//! lands; `--chain` only decides which one is listed first.
//!
//! ```text
//! cargo run -q -p keypair-generator-core --example ecdh_address -- \
//!   --key <xprv|tprv|xpub|tpub> --path "m/1'/6'" --index 2
//!
//!   --key <text>          extended key; `--key-file <path>` keeps it out of the shell history
//!   --path <path>         profile path (default `m/1'/6'`). A **public** key cannot derive a
//!                         hardened path — then the path must be empty (the key *is* the profile)
//!                         or non-hardened (`0/1`), because that is the only thing an xpub can do.
//!   --index <n>           slot index (BIP-32 child, `0 ..= 2^31-1`); default 0
//!   --range <n>           print `n` addresses starting at `--index` (a recovery scan)
//!   --chain <net>         `galaxy-testnet|testnet|stn|mainnet` — default: from the key's version
//!                         bytes (`xprv`/`xpub` → mainnet, `tprv`/`tpub` → testnet). Overriding is
//!                         normal: the Galaxy bot key is an `xprv` whose addresses are testnet.
//!   --counterparty <hex>  other party's public key (66/130 hex) → also print the BRC-42 address
//!   --prefix <text>       invoice prefix for that derivation (e.g. `0o-to-1o/subscription`)
//!   --suffix <text>       invoice suffix (default `[<index>]`); `--format raw|brc29` (default raw)
//!   --json                machine-readable output
//! ```
//!
//! Exit codes: 0 = ok, 2 = usage error (bad key, hardened path on a public key, bad index).
//!
//! The library stays free of I/O: this is an example binary, not part of `core`. (It replaced
//! `galaxy_overview`, which derived a *fixed* seed text and a `reward_address` from the TOMLs —
//! both gone: the reward key is a PKI profile (`m/1'/6'`) and the chain carries `reward_xpub`.)

use std::env;
use std::fs;
use std::process::ExitCode;

use keypair_generator_core::bip32::{ExtendedKey, hash160, p2pkh_address};
use keypair_generator_core::derive::Network;
use keypair_generator_core::ecdh::{
    BRC29_PROTOCOL_ID, InvoiceFormat, child_private_from, compose_raw_invoice, invoice_for,
    parse_public_key,
};
use secp256k1::{PublicKey, SecretKey};

const DEFAULT_PATH: &str = "m/1'/6'";
const HARDENED_OFFSET: u32 = 0x8000_0000;

struct Options {
    key: String,
    path: String,
    index: u32,
    range: u32,
    chain: Option<Network>,
    counterparty: Option<String>,
    prefix: String,
    suffix: Option<String>,
    format: InvoiceFormat,
    json: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self {
            key: String::new(),
            path: DEFAULT_PATH.to_string(),
            index: 0,
            range: 1,
            chain: None,
            counterparty: None,
            prefix: String::new(),
            suffix: None,
            format: InvoiceFormat::Raw,
            json: false,
        };
        let mut iter = args.iter().peekable();
        while let Some(arg) = iter.next() {
            let mut value = |name: &str| -> Result<String, String> {
                iter.next()
                    .map(|v| v.trim().to_string())
                    .ok_or_else(|| format!("{name} needs a value"))
            };
            match arg.as_str() {
                "--key" => options.key = value("--key")?,
                "--key-file" => {
                    let path = value("--key-file")?;
                    options.key = fs::read_to_string(&path)
                        .map_err(|error| format!("cannot read {path}: {error}"))?
                        .trim()
                        .to_string();
                }
                "--path" => options.path = value("--path")?,
                "--index" => options.index = parse_index(&value("--index")?)?,
                "--range" => options.range = parse_range(&value("--range")?)?,
                "--chain" => options.chain = Some(parse_chain(&value("--chain")?)?),
                "--counterparty" => options.counterparty = Some(value("--counterparty")?),
                "--prefix" => options.prefix = value("--prefix")?,
                "--suffix" => options.suffix = Some(value("--suffix")?),
                "--format" => {
                    options.format = match value("--format")?.to_ascii_lowercase().as_str() {
                        "raw" => InvoiceFormat::Raw,
                        "brc29" | "brc43" => InvoiceFormat::Brc29,
                        other => return Err(format!("--format must be raw|brc29 (got {other})")),
                    }
                }
                "--json" => options.json = true,
                "-h" | "--help" => return Err("help".to_string()),
                other => return Err(format!("unknown option: {other}")),
            }
        }
        if options.key.is_empty() {
            return Err("--key or --key-file is required".to_string());
        }
        if options.counterparty.is_some() && options.prefix.trim().is_empty() {
            return Err(
                "--counterparty needs --prefix (the invoice must not be empty)".to_string(),
            );
        }
        Ok(options)
    }
}

fn parse_index(text: &str) -> Result<u32, String> {
    let index: u32 = text
        .parse()
        .map_err(|_| format!("--index must be a number (got {text})"))?;
    if index >= HARDENED_OFFSET {
        return Err(format!(
            "--index {index} is in the hardened range; an address slot is a non-hardened child"
        ));
    }
    Ok(index)
}

fn parse_range(text: &str) -> Result<u32, String> {
    let range: u32 = text
        .parse()
        .map_err(|_| format!("--range must be a number (got {text})"))?;
    if range == 0 || range > 1_000 {
        return Err("--range must be between 1 and 1000".to_string());
    }
    Ok(range)
}

fn parse_chain(text: &str) -> Result<Network, String> {
    match text.to_ascii_lowercase().as_str() {
        "mainnet" | "main" | "xprv" | "xpub" => Ok(Network::Mainnet),
        "testnet" | "galaxy-testnet" | "galaxy" | "stn" | "tprv" | "tpub" => Ok(Network::Testnet),
        other => Err(format!(
            "--chain must be galaxy-testnet|testnet|stn|mainnet (got {other})"
        )),
    }
}

/// One BIP-32 path segment: `6`, `6'`, `6h`. Hardened only where the caller asked for it.
fn parse_segment(segment: &str) -> Result<(u32, bool), String> {
    let (digits, hardened) = match segment.strip_suffix('\'') {
        Some(rest) => (rest, true),
        None => match segment.strip_suffix(['h', 'H']) {
            Some(rest) => (rest, true),
            None => (segment, false),
        },
    };
    let value: u32 = digits
        .parse()
        .map_err(|_| format!("bad path segment `{segment}`"))?;
    if value >= HARDENED_OFFSET {
        return Err(format!("path segment `{segment}` is out of range"));
    }
    Ok((value, hardened))
}

/// The path as child numbers, split into the part a **public** key can walk and the rest.
fn walk_path(key: &ExtendedKey, path: &str) -> Result<ExtendedKey, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "m" || trimmed == "m/" {
        return Ok(key.clone());
    }
    let body = trimmed.trim_start_matches("m/").trim_start_matches("M/");
    let mut current = key.clone();
    for segment in body.split('/').filter(|part| !part.is_empty()) {
        let (value, hardened) = parse_segment(segment)?;
        let child = if hardened {
            if !current.is_private() {
                return Err(format!(
                    "`{path}` contains the hardened step `{segment}`, and this key is public — \
                     an xpub/tpub cannot derive it. Pass the key of the profile itself \
                     (its depth is already `{path}`) or a non-hardened path."
                ));
            }
            value | HARDENED_OFFSET
        } else {
            value
        };
        current = current
            .derive_child(child)
            .map_err(|error| format!("deriving `{segment}` failed: {error}"))?;
    }
    Ok(current)
}

/// Which network the key text itself claims (version bytes), if it is a known one.
fn network_of(key: &ExtendedKey) -> Option<Network> {
    let version = &key.0[0..4];
    [Network::Mainnet, Network::Testnet]
        .into_iter()
        .find(|network| version == network.private_version() || version == network.public_version())
}

fn secret_of(key: &ExtendedKey) -> Result<SecretKey, String> {
    let bytes: [u8; 32] = key
        .key()
        .try_into()
        .map_err(|_| "the extended key does not carry a 32-byte private key".to_string())?;
    SecretKey::from_secret_bytes(bytes).map_err(|error| format!("bad private key: {error}"))
}

/// Both spellings of the same key — the open mainnet/testnet question, made visible instead of
/// hidden behind a default. `hash160` is what actually identifies the key.
struct Encodings {
    hash160: String,
    testnet: String,
    mainnet: String,
}

fn encodings_of(public: &[u8]) -> Result<Encodings, String> {
    let bytes: [u8; 33] = public.try_into().map_err(|_| {
        format!(
            "expected a 33-byte compressed public key, got {}",
            public.len()
        )
    })?;
    let hash = hash160(&bytes);
    Ok(Encodings {
        hash160: hex::encode(hash),
        testnet: p2pkh_address(0x6f, &hash),
        mainnet: p2pkh_address(0x00, &hash),
    })
}

/// `testnet m…  ·  mainnet 1…`, primary first.
fn both_encodings(encodings: &Encodings, primary: Network) -> String {
    let (first, second) = match primary {
        Network::Testnet => (
            (Network::Testnet, &encodings.testnet),
            (Network::Mainnet, &encodings.mainnet),
        ),
        Network::Mainnet => (
            (Network::Mainnet, &encodings.mainnet),
            (Network::Testnet, &encodings.testnet),
        ),
    };
    format!(
        "{} {}  ·  {} {}",
        first.0.as_str(),
        first.1,
        second.0.as_str(),
        second.1
    )
}

fn nonce_suffix(index: u32) -> String {
    format!("[{index}]")
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let options = match Options::parse(&args) {
        Ok(options) => options,
        Err(message) => {
            if message != "help" {
                eprintln!("error: {message}");
            }
            eprintln!(
                "usage: cargo run -q -p keypair-generator-core --example ecdh_address -- \
                 --key <xprv|tprv|xpub|tpub> [--path {}] [--index 0] [--range 1] \
                 [--chain galaxy-testnet] [--counterparty <pubkey> --prefix <invoice>] [--json]",
                DEFAULT_PATH
            );
            return ExitCode::from(2);
        }
    };

    match run(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(options: &Options) -> Result<(), String> {
    let key = ExtendedKey::decode(&options.key).map_err(|error| format!("bad key: {error}"))?;
    let network = options
        .chain
        .or_else(|| network_of(&key))
        .unwrap_or_default();
    let profile = walk_path(&key, &options.path)?;
    let profile_encodings = encodings_of(
        &profile
            .public_key()
            .map_err(|error| format!("no public key: {error}"))?,
    )?;
    let profile_xpub = if profile.is_private() {
        profile
            .neuter(network.public_version())
            .map_err(|error| format!("cannot neuter the profile key: {error}"))?
            .encode()
    } else {
        profile.encode()
    };

    let counterparty = match &options.counterparty {
        Some(text) => Some(parse_public_key(text).map_err(|error| format!("{error}"))?),
        None => None,
    };
    let mut rows = Vec::new();
    for offset in 0..options.range {
        let index = options.index + offset;
        let slot = if profile.is_private() {
            profile.derive_child(index)
        } else {
            profile.derive_child_public(index)
        }
        .map_err(|error| format!("deriving the slot {index} failed: {error}"))?;
        let slot_public = slot
            .public_key()
            .map_err(|error| format!("no public key: {error}"))?;
        let bip32 = encodings_of(&slot_public)?;

        let ecdh = match counterparty {
            Some(counterparty) => {
                let secret = secret_of(&slot)?;
                let suffix = options
                    .suffix
                    .clone()
                    .unwrap_or_else(|| nonce_suffix(index));
                let invoice = match options.format {
                    InvoiceFormat::Raw => compose_raw_invoice(&options.prefix, &suffix)
                        .map_err(|error| error.to_string())?,
                    InvoiceFormat::Brc29 => invoice_for(
                        InvoiceFormat::Brc29,
                        2,
                        BRC29_PROTOCOL_ID,
                        &options.prefix,
                        &suffix,
                    )
                    .map_err(|error| error.to_string())?,
                };
                let child = child_private_from(&secret, &counterparty, &invoice)
                    .map_err(|error| error.to_string())?;
                let child_public = PublicKey::from_secret_key(&child);
                Some(EcdhRow {
                    invoice,
                    public_key: hex::encode(child_public.serialize()),
                    encodings: encodings_of(&child_public.serialize())?,
                })
            }
            None => None,
        };

        rows.push(Row {
            index,
            suffix: nonce_suffix(index),
            path: {
                let base = options.path.trim().trim_end_matches('/').trim();
                if base.is_empty() {
                    format!("<key>/{index}")
                } else {
                    format!("{base}/{index}")
                }
            },
            public_key: hex::encode(slot_public),
            bip32,
            ecdh,
        });
    }

    if options.json {
        let payload = serde_json::json!({
            "key": {
                "kind": if key.is_private() { "private" } else { "public" },
                "depth": key.depth(),
                "claimedNetwork": network_of(&key).map(|n| n.as_str()),
            },
            // The chain decides the order, not the truth: both encodings are always printed.
            "chain": network.as_str(),
            "profilePath": options.path.trim(),
            "profileXpub": profile_xpub,
            "profileBip32": {
                "hash160": profile_encodings.hash160,
                "testnet": profile_encodings.testnet,
                "mainnet": profile_encodings.mainnet,
            },
            "counterparty": options.counterparty,
            "rows": rows.iter().map(|row| serde_json::json!({
                "index": row.index,
                "suffix": row.suffix,
                "path": row.path,
                "publicKey": row.public_key,
                "bip32": {
                    "hash160": row.bip32.hash160,
                    "testnet": row.bip32.testnet,
                    "mainnet": row.bip32.mainnet,
                },
                "ecdh": row.ecdh.as_ref().map(|ecdh| serde_json::json!({
                    "invoice": ecdh.invoice,
                    "publicKey": ecdh.public_key,
                    "hash160": ecdh.encodings.hash160,
                    "testnet": ecdh.encodings.testnet,
                    "mainnet": ecdh.encodings.mainnet,
                })),
            })).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
        return Ok(());
    }

    println!(
        "key            {} (depth {}, version says {})",
        if key.is_private() {
            "private"
        } else {
            "public"
        },
        key.depth(),
        network_of(&key).map_or("unknown", Network::as_str)
    );
    println!(
        "profile        {}",
        if options.path.trim().is_empty() {
            "(the key itself)"
        } else {
            options.path.trim()
        }
    );
    println!("profile xpub   {profile_xpub}");
    println!(
        "profile bip32  {}",
        both_encodings(&profile_encodings, network)
    );
    if let Some(counterparty) = &counterparty {
        println!("counterparty   {}", hex::encode(counterparty.serialize()));
        println!(
            "invoice format {}",
            match options.format {
                InvoiceFormat::Raw => "raw (`<prefix>/<suffix>`)",
                InvoiceFormat::Brc29 => "brc29 (`2-<protocol>-<prefix> <suffix>`)",
            }
        );
    }
    println!();
    println!("The BIP-32 address is the nonce; the ECDH address is derived from it.");
    for row in &rows {
        println!();
        println!(
            "index {}  suffix {}  path {}",
            row.index, row.suffix, row.path
        );
        println!("  bip32 (nonce)  {}", both_encodings(&row.bip32, network));
        match &row.ecdh {
            Some(ecdh) => {
                println!(
                    "  ecdh           {}",
                    both_encodings(&ecdh.encodings, network)
                );
                println!("  invoice        {}", ecdh.invoice);
            }
            None => println!("  ecdh           — (give --counterparty and --prefix)"),
        }
    }
    Ok(())
}

struct EcdhRow {
    invoice: String,
    public_key: String,
    encodings: Encodings,
}

struct Row {
    index: u32,
    suffix: String,
    path: String,
    public_key: String,
    bip32: Encodings,
    ecdh: Option<EcdhRow>,
}
