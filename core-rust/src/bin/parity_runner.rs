//! parity_runner — runner for `cross-platform-parity` (1o Keypair Generator).
//!
//! The 1o core **generates and derives**; it can sign via `secp256k1` (the same C library
//! every other column is measured against). That is why this runner serves **four** topics:
//! `derive-mnemonic`, `bip39-seed`, `ecdsa-rfc6979` and `ecdsa-verify`.
//!
//! **Why the ECDSA topics live here even though the core does not ship them as a product feature:** this
//! is the control point of the whole comparison. `mahnour-rust` pulls `nour` in, `mahnour-zeta`
//! computes on its own, this core pulls in **only** `secp256k1` + hashes + `bsv58` (no wallet frame,
//! no network). If it returns the same time for `ecdsa-rfc6979` as `mahnour-rust`, then `nour`
//! costs **nothing** on the signing path — and the Zeta number is a statement about Zeta, not about
//! the others' dependencies. (`secp256k1` 0.33 is the world of libsecp256k1; the signature is the
//! same r‖s hex as everywhere, libsecp normalises low-S.)
//!
//! **Two output modes, one compute kernel** (deliberately no second binary: `fields_runner` was
//! the same `DeriveRequest` in a different frame — duplication that drifts apart on the first
//! failure):
//!
//! 1. **Rig protocol** (default) — NDJSON on stdin `{"id","mnemonic","passphrase","path"}`,
//!    output `{"id","out":"<pubkey-hex>"}`. Invocation: `parity_runner -- derive-mnemonic`.
//!    This mode knows **no** expected values.
//! 2. **Field mode** `--fields` — TAB-separated in, `|`-separated out, **all** fields:
//!    ```text
//!    id <TAB> mnemonic <TAB> passphrase <TAB> path <TAB> main|test
//!    id|xprv|xpub|address|publicKey|masterFingerprint|depth|net
//!    ```
//!    `core-zeta/compare/run.mjs` uses it for the comparison against `core-zeta`. No expected
//!    values here either — the comparing happens in the script, and additionally against the frozen
//!    values of the Python oracle (an implementation must not be its own oracle).

use keypair_generator_core::{api, bip39, derive, ecdh};
use std::io::{self, BufRead, Write};
use std::time::Instant;

/// One case, whichever frame it comes from. `None` = the request was incomplete.
fn derive_of(
    mnemonic: &str,
    passphrase: &str,
    path: &str,
    net: derive::Network,
) -> Result<derive::Derived, String> {
    let request = api::DeriveRequest {
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        path: path.to_string(),
        base_path: None,
        bracket_child: false,
        network: net,
    };
    api::derive_keypair(&request).map_err(|e| format!("derive: {e:?}"))
}

fn net_name(n: derive::Network) -> &'static str {
    match n {
        derive::Network::Mainnet => "main",
        derive::Network::Testnet => "test",
    }
}

// ── ECDSA (topics `ecdsa-rfc6979`, `ecdsa-verify`) ──────────────────────────────────────────
//
// Deliberately via `secp256k1` (libsecp256k1) and not via a nonce of our own: the comparison measures
// the **library** that 0o and 1o use. libsecp brings RFC 6979 + low-S; a nonce of our own
// would be a second, unreviewed computation — exactly defect B1 of `bsv-wasm`.

fn hex32(s: &str, feld: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("{feld} hex: {e}"))?;
    let len = raw.len();
    raw.try_into()
        .map_err(|_| format!("{feld}: expected 32 bytes, got {len}"))
}

/// `priv` + `hash` → r‖s (64 Byte hex, Low-S).
fn sign_case(case: &serde_json::Value) -> Result<String, String> {
    use secp256k1::{Message, SecretKey, ecdsa};
    let priv_hex = case["priv"].as_str().ok_or("field 'priv' is missing")?;
    let hash_hex = case["hash"].as_str().ok_or("field 'hash' is missing")?;
    let secret =
        SecretKey::from_secret_bytes(hex32(priv_hex, "priv")?).map_err(|e| format!("priv: {e}"))?;
    let digest = Message::from_digest(hex32(hash_hex, "hash")?);
    // `ecdsa::sign` (0.33) instead of the deprecated method — the same path, without extra context.
    Ok(hex::encode(
        ecdsa::sign(digest, &secret).serialize_compact(),
    ))
}

/// `pubkey` (33 Byte) + `hash` + `rs` (64 Byte) → `01`/`00`.
fn verify_case(case: &serde_json::Value) -> Result<String, String> {
    use secp256k1::{Message, PublicKey, ecdsa};
    let pub_hex = case["pubkey"].as_str().ok_or("field 'pubkey' is missing")?;
    let hash_hex = case["hash"].as_str().ok_or("field 'hash' is missing")?;
    let rs_hex = case["rs"].as_str().ok_or("field 'rs' is missing")?;
    let pub_raw = hex::decode(pub_hex).map_err(|e| format!("pubkey hex: {e}"))?;
    let pk = PublicKey::from_slice(&pub_raw).map_err(|e| format!("pubkey: {e}"))?;
    let rs_raw = hex::decode(rs_hex).map_err(|e| format!("rs hex: {e}"))?;
    let sig = ecdsa::Signature::from_compact(&rs_raw).map_err(|e| format!("rs: {e}"))?;
    let digest = Message::from_digest(hex32(hash_hex, "hash")?);
    match ecdsa::verify(&sig, digest, &pk) {
        Ok(()) => Ok("01".to_string()),
        Err(_) => Ok("00".to_string()),
    }
}

fn net_of(s: &str) -> derive::Network {
    match s.trim() {
        "test" => derive::Network::Testnet,
        _ => derive::Network::Mainnet,
    }
}

// ── Mode 2: field comparison (TAB in, `|` out) ─────────────────────────────────────────────
fn fields_line(line: &str, out: &mut impl Write) {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() < 5 {
        let _ = writeln!(out, "?|too few columns ({})", f.len());
        return;
    }
    let (id, mnemonic, passphrase, path, net) = (f[0], f[1], f[2], f[3], f[4]);
    match derive_of(mnemonic, passphrase, path, net_of(net)) {
        Ok(d) => {
            let _ = writeln!(
                out,
                "{}|{}|{}|{}|{}|{}|{}|{}",
                id,
                d.xprv,
                d.xpub,
                d.address,
                d.public_key,
                d.master_fingerprint,
                d.depth,
                net_name(d.network)
            );
        }
        // An error is a **result**, not a silent gap: the comparer then sees
        // "this side does not compute here at all" instead of a missing line.
        Err(e) => {
            let _ = writeln!(out, "{}|ERROR: {}", id, e.replace('|', "/"));
        }
    }
}

// ── Mode 3: ECDH/BRC-42 (TAB in, `|` out) ───────────────────────────────────────────────
// Input:   `id <TAB> mnemonic <TAB> passphrase <TAB> path <TAB> net <TAB> counterparty33
//           <TAB> prefix <TAB> suffix <TAB> nonce`   (nonce may be empty)
// Output:  `id|invoice|sharedSecret|tweak|identityPublicKey|identityAddress|publicKey|address|
//           counterpartyAddress|net`
//
// **Arithmetic in the 0o form** (`<prefix>/<suffix>[/[<nonce>]]`, `InvoiceFormat::Raw`), because
// `mahnour-zeta`'s `ecdh_invoice` builds exactly that string. The BRC-43 form
// (`2-<level>-<protocol>-…`) is a *different* computation and therefore a different address — that would be
// a case of its own, not a side effect.
fn ecdh_line(line: &str, out: &mut impl Write) {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() < 8 {
        let _ = writeln!(out, "?|too few columns ({})", f.len());
        return;
    }
    let (id, mnemonic, passphrase, path, net) = (f[0], f[1], f[2], f[3], f[4]);
    let nonce = f.get(8).copied().unwrap_or("").trim();
    let suffix = if nonce.is_empty() {
        f[7].to_string()
    } else {
        format!("{}/[{}]", f[7], nonce)
    };

    let request = ecdh::EcdhRequest {
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        path: path.to_string(),
        network: net_of(net),
        counterparty_public_key: f[5].to_string(),
        security_level: 2,
        protocol_id: "3241645161d8".to_string(),
        prefix: f[6].to_string(),
        suffix,
        random: String::new(),
        invoice_format: ecdh::InvoiceFormat::Raw,
    };

    match api::derive_payment_key(&request) {
        Ok(d) => {
            let _ = writeln!(
                out,
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                id,
                d.invoice,
                d.shared_secret,
                d.tweak,
                d.identity_public_key,
                d.identity_address,
                d.public_key,
                d.address,
                d.counterparty_address,
                net_name(d.network)
            );
        }
        Err(e) => {
            let _ = writeln!(out, "{}|ERROR: {:?}", id, e);
        }
    }
}

// ── Mode 4: the three-stage chain (like the UI `#/generator`) ───────────────────────
// Input:   `id <TAB> mnemonic <TAB> passphrase <TAB> path <TAB> net <TAB> counterparty33
//           <TAB> prefix <TAB> suffix <TAB> nonce`   (nonce may be empty)
//
// Step 1 mnemonic -> seed, step 2 BIP-32 at `path` (the **child keypair**), step 3
// ECDH **from exactly that child** — the same path, no second derivation. Exactly the way the
// UI shows it; a comparison with separate paths would not test the seam.
//
// Output (17 columns after the id):
//   seed | xprv | xpub | address | publicKey | masterFingerprint | depth
//        | invoice | sharedSecret | tweak | identityPublicKey | identityAddress
//        | ecdhPublicKey | ecdhAddress | counterpartyAddress | net
fn chain_line(line: &str, out: &mut impl Write) {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() < 8 {
        let _ = writeln!(out, "?|too few columns ({})", f.len());
        return;
    }
    let id = f[0];
    let (mnemonic, passphrase, path, net) = (f[1], f[2], f[3], f[4]);
    let nonce = f.get(8).copied().unwrap_or("").trim();
    let suffix_mode = f.get(9).copied().unwrap_or("counter").trim();
    let suffix_index: u32 = f
        .get(10)
        .copied()
        .unwrap_or("0")
        .trim()
        .parse()
        .unwrap_or(0);
    let network = net_of(net);

    let nonce_part = if nonce.is_empty() {
        String::new()
    } else {
        format!("/[{}]", nonce)
    };

    // Suffix per mode:
    //   counter — the number (previous behaviour)
    //   address — the P2PKH address of the child keypair at slot `suffixIndex` under `path`
    // The 7 as a literal was a decision, not a derivation.
    let suffix = if suffix_mode == "address" {
        let addr_path = format!("{}/{}", path.trim_end_matches('/'), suffix_index);
        match derive_of(mnemonic, passphrase, &addr_path, network) {
            Ok(d) => format!("{}{}", d.address, nonce_part),
            Err(e) => {
                let _ = writeln!(out, "{}|ERROR suffix: {e}", id);
                return;
            }
        }
    } else {
        format!("{}{}", f[7], nonce_part)
    };

    // ── Step 1: mnemonic -> seed ──
    let seed = match bip39::mnemonic_to_seed(mnemonic, passphrase) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(out, "{}|ERROR seed: {e:?}", id);
            return;
        }
    };

    // ── Step 2: BIP-32 ──
    let derived = match derive_of(mnemonic, passphrase, path, network) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(out, "{}|ERROR derive: {e}", id);
            return;
        }
    };

    // ── Step 3: ECDH from the child keypair (same path) ──
    let request = ecdh::EcdhRequest {
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        path: path.to_string(),
        network,
        counterparty_public_key: f[5].to_string(),
        security_level: 2,
        protocol_id: "3241645161d8".to_string(),
        prefix: f[6].to_string(),
        suffix,
        random: String::new(),
        invoice_format: ecdh::InvoiceFormat::Raw,
    };
    let d = match api::derive_payment_key(&request) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(out, "{}|ERROR ecdh: {e:?}", id);
            return;
        }
    };

    let _ = writeln!(
        out,
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        id,
        hex::encode(seed),
        derived.xprv,
        derived.xpub,
        derived.address,
        derived.public_key,
        derived.master_fingerprint,
        derived.depth,
        d.invoice,
        d.shared_secret,
        d.tweak,
        d.identity_public_key,
        d.identity_address,
        d.public_key,
        d.address,
        d.counterparty_address,
        net_name(d.network)
    );
}

// ── Mode 5: the suffix scan (BRC-42 recovery listing) ────────────────────────────────
// Input: one JSON request per line —
//   id, mnemonic, passphrase, path, net, counterpartyPublicKey, prefix, suffixTemplate,
//   securityLevel, protocolId, random, invoiceFormat ("brc29"|"raw"), from, count, nonceBasePath
//
// Output: one line **per row**, because a scan is a list:
//   id | index | invoice | nonceAddress | publicKey | address
// (`nonceAddress` is empty when the suffix is not the bare index — see `suffix_is_index`.)
//
// This is the oracle for `mz_ecdh_range`: `core-zeta/compare/ecdh.mjs` feeds the frozen rows back
// into the module, and the app compares Zeta's rows with these at runtime.
fn ecdh_range_line(line: &str, out: &mut impl Write) {
    let case: serde_json::Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(e) => {
            let _ = writeln!(out, "?|json: {e}");
            return;
        }
    };
    let text = |key: &str| case[key].as_str().unwrap_or("").to_string();
    let number = |key: &str, fallback: u64| case[key].as_u64().unwrap_or(fallback);
    let id = text("id");
    let request = ecdh::EcdhRangeRequest {
        mnemonic: text("mnemonic"),
        passphrase: text("passphrase"),
        path: text("path"),
        network: net_of(&text("net")),
        counterparty_public_key: text("counterpartyPublicKey"),
        security_level: number("securityLevel", 2) as u8,
        protocol_id: {
            let given = text("protocolId");
            if given.is_empty() {
                ecdh::BRC29_PROTOCOL_ID.to_string()
            } else {
                given
            }
        },
        prefix: text("prefix"),
        suffix_template: text("suffixTemplate"),
        random: text("random"),
        from: number("from", 0) as u32,
        count: number("count", 10) as u32,
        invoice_format: match text("invoiceFormat").as_str() {
            "brc29" => ecdh::InvoiceFormat::Brc29,
            _ => ecdh::InvoiceFormat::Raw,
        },
        nonce_base_path: {
            let given = text("nonceBasePath");
            if given.is_empty() {
                ecdh::DEFAULT_NONCE_BASE_PATH.to_string()
            } else {
                given
            }
        },
    };
    match ecdh::derive_range(&request) {
        Ok(scan) => {
            for entry in &scan.entries {
                let _ = writeln!(
                    out,
                    "{}|{}|{}|{}|{}|{}",
                    id,
                    entry.index,
                    entry.invoice,
                    entry.nonce_address,
                    entry.public_key,
                    entry.address
                );
            }
        }
        Err(e) => {
            let _ = writeln!(out, "{}|ERROR scan: {e:?}", id);
        }
    }
}

// ── Mode 1: rig protocol (NDJSON in, NDJSON out) ───────────────────────────────────────
fn rig_result(case: &serde_json::Value, topic: &str) -> Result<String, String> {
    match topic {
        "ecdsa-rfc6979" => sign_case(case),
        "ecdsa-verify" => verify_case(case),
        "derive-mnemonic" => {
            let mnemonic = case["mnemonic"]
                .as_str()
                .ok_or("field 'mnemonic' is missing");
            let path = case["path"].as_str().ok_or("field 'path' is missing");
            match (mnemonic, path) {
                (Ok(m), Ok(p)) => derive_of(
                    m,
                    case["passphrase"].as_str().unwrap_or(""),
                    p,
                    derive::Network::Mainnet,
                )
                .map(|d| d.public_key),
                (Err(e), _) | (_, Err(e)) => Err(e.to_string()),
            }
        }
        // Only the seed — the dominance measurement: 2048 PBKDF2 rounds of HMAC-SHA512 against everything
        // that follows. The same call as in `derive-mnemonic`, just without BIP-32.
        "bip39-seed" => {
            let mnemonic = case["mnemonic"]
                .as_str()
                .ok_or("field 'mnemonic' is missing")?;
            bip39::mnemonic_to_seed(mnemonic, case["passphrase"].as_str().unwrap_or(""))
                .map(|s| hex::encode(s))
                .map_err(|e| format!("seed: {e:?}"))
        }
        other => Err(format!("unknown topic: {other}")),
    }
}

fn rig_line(case: &serde_json::Value, topic: &str, out: &mut impl Write) {
    let id = case["id"].as_str().unwrap_or("?").replace('"', "");
    match rig_result(case, topic) {
        Ok(hex) => {
            let _ = writeln!(out, "{{\"id\":\"{id}\",\"out\":\"{hex}\"}}");
        }
        Err(e) => {
            let _ = writeln!(
                out,
                "{{\"id\":\"{id}\",\"error\":\"{}\"}}",
                e.replace('"', "'")
            );
        }
    }
}

// ── Bench (`--bench <thema>`) ───────────────────────────────────────────────────────────────
// Protocol as in `rig_line`, plus `n` (operations per round) and `rounds`; the output carries `nsPerOp`
// (median of the rounds). The `out` hex is the correctness gate: without it, no number.
fn bench(topic: &str) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let case: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(out, "{{\"id\":\"?\",\"error\":\"json: {e}\"}}");
                continue;
            }
        };
        let id = case["id"].as_str().unwrap_or("?").replace('"', "");
        let n = case["n"].as_u64().unwrap_or(20).max(1) as usize;
        let rounds = case["rounds"].as_u64().unwrap_or(3).max(1) as usize;

        // Warm-up — a session's first measurement comes out too low (rule R3).
        if let Err(e) = rig_result(&case, topic) {
            let _ = writeln!(
                out,
                "{{\"id\":\"{id}\",\"error\":\"{}\"}}",
                e.replace('"', "'")
            );
            continue;
        }

        let mut per_round = Vec::with_capacity(rounds);
        let mut digest = String::new();
        let mut error: Option<String> = None;
        for _ in 0..rounds {
            let t0 = Instant::now();
            for _ in 0..n {
                match rig_result(&case, topic) {
                    Ok(h) => digest = h,
                    Err(e) => {
                        error = Some(e);
                        break;
                    }
                }
            }
            per_round.push(t0.elapsed().as_nanos() as f64 / n as f64);
            if error.is_some() {
                break;
            }
        }
        if let Some(e) = error {
            let _ = writeln!(
                out,
                "{{\"id\":\"{id}\",\"error\":\"{}\"}}",
                e.replace('"', "'")
            );
            continue;
        }

        let mut sorted = per_round.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let ns_median = sorted[sorted.len() / 2];
        let ns_min = sorted[0];
        let rounds_json = per_round
            .iter()
            .map(|v| format!("{v:.1}"))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(
            out,
            "{{\"id\":\"{id}\",\"out\":\"{digest}\",\"n\":{n},\"nsPerOp\":{ns_median:.1},\"nsMin\":{ns_min:.1},\"roundsNs\":[{rounds_json}]}}"
        );
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "--bench" {
        bench(std::env::args().nth(2).unwrap_or_default().as_str());
        return;
    }
    let fields = mode == "--fields";
    let ecdh = mode == "--ecdh";
    let chain = mode == "--chain";
    let scan = mode == "--ecdh-range";
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if fields {
            fields_line(&line, &mut out);
            continue;
        }
        if ecdh {
            ecdh_line(&line, &mut out);
            continue;
        }
        if chain {
            chain_line(&line, &mut out);
            continue;
        }
        if scan {
            ecdh_range_line(&line, &mut out);
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(case) => rig_line(&case, &mode, &mut out),
            Err(e) => {
                let _ = writeln!(out, "{{\"id\":\"?\",\"error\":\"json: {e}\"}}");
            }
        }
    }
}
