//! Where the entropy for a new seed comes from — and how it is combined.
//!
//! The Coldcard lesson (2021) is the reason this module exists at all: "good crypto, bad
//! entropy" is a real failure mode, and a silent fallback to a weak source is invisible from
//! the outside. So:
//!
//! * `system` is the OS CSPRNG (`getrandom`) — the default, never a PRNG we seed ourselves.
//! * `dice`, `coin`, `mouse`, `hex` let the user contribute *physical* entropy.
//! * `mix` (default) hashes the user material and XORs it onto a fresh CSPRNG stream, so a
//!   broken user source can never make the result weaker than the OS CSPRNG.
//! * `replace` uses only the user material and **refuses** anything below 128 bit.
//!
//! Every path funnels into `entropy_bytes_for_word_count` bytes, which
//! [`crate::bip39::entropy_to_mnemonic`] turns into words.

use crate::bip39::entropy_bytes_for_word_count;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Minimum estimated entropy for `replace` mode. Below this the CSPRNG must stay in the mix.
pub const MIN_REPLACE_BITS: f64 = 128.0;

/// Mouse samples needed for 128 conservative bits (2 bit per sample: x/y/t correlate).
pub const MOUSE_MIN_SAMPLES: usize = 64;

/// Entropy sources offered in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntropyMethod {
    System,
    Dice,
    Coin,
    Mouse,
    Hex,
}

/// How user entropy is combined with the OS CSPRNG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntropyMode {
    /// Hash the user material and XOR it onto a CSPRNG stream (recommended).
    Mix,
    /// Use only the user material; requires at least [`MIN_REPLACE_BITS`].
    Replace,
}

impl Default for EntropyMode {
    fn default() -> Self {
        EntropyMode::Mix
    }
}

/// What the UI sends for a generation request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntropyRequest {
    #[serde(default = "default_method")]
    pub method: EntropyMethod,
    #[serde(default)]
    pub mode: EntropyMode,
    /// Raw user input, method-specific: dice digits 1-6, coin digits 0/1,
    /// hex bytes, or mouse samples `x,y,t;x,y,t`.
    #[serde(default)]
    pub payload: String,
}

fn default_method() -> EntropyMethod {
    EntropyMethod::System
}

impl Default for EntropyRequest {
    fn default() -> Self {
        Self {
            method: EntropyMethod::System,
            mode: EntropyMode::Mix,
            payload: String::new(),
        }
    }
}

/// Result of resolving entropy: the bytes to encode, where they came from and how many bits
/// the *user* contributed (0 for `system`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedEntropy {
    pub bytes: Vec<u8>,
    /// Human-readable provenance, e.g. `system` or `dice+mix`.
    pub source: String,
    pub user_bits: f64,
}

/// Reads `len` bytes from the OS CSPRNG.
///
/// This is the only entropy source that is trusted unconditionally. A failure here is fatal
/// for the request (there is no fallback — a fallback would be the bug).
pub fn csprng(len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).map_err(|error| {
        Error::Crypto(format!(
            "the operating system refused to provide randomness: {error}"
        ))
    })?;
    Ok(bytes)
}

/// Parses dice rolls; every character outside `1..=6` is ignored (spaces, commas, dashes).
pub fn parse_dice(payload: &str) -> Result<Vec<u8>> {
    let rolls: Vec<u8> = payload
        .chars()
        .filter(|c| ('1'..='6').contains(c))
        .map(|c| c as u8 - b'0')
        .collect();
    if rolls.is_empty() {
        return Err(Error::invalid(
            "enter dice rolls as digits 1-6, e.g. 4 1 6 6 3 2",
        ));
    }
    if payload
        .chars()
        .any(|c| ('7'..='9').contains(&c) || c == '0')
    {
        return Err(Error::invalid("a six-sided die only has 1-6"));
    }
    Ok(rolls)
}

/// Parses coin flips (0 = tails, 1 = heads). `h`/`t` are accepted as well.
pub fn parse_coin(payload: &str) -> Result<Vec<u8>> {
    let mut flips = Vec::new();
    for c in payload.chars() {
        match c {
            '0' | 't' | 'T' => flips.push(0),
            '1' | 'h' | 'H' => flips.push(1),
            _ => {}
        }
    }
    if flips.is_empty() {
        return Err(Error::invalid(
            "enter coin flips as 0/1 (or h/t), e.g. 1 0 1 1 0",
        ));
    }
    Ok(flips)
}

/// Parses hex bytes; whitespace, commas, dashes and a `0x` prefix are ignored.
pub fn parse_hex(payload: &str) -> Result<Vec<u8>> {
    let trimmed = payload.trim();
    let without_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = without_prefix
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ',' | '-' | ':' | '_'))
        .collect();

    if cleaned.is_empty() {
        return Err(Error::invalid("enter the entropy as hex, e.g. 00ff…"));
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::invalid("hex entropy may only contain 0-9 and a-f"));
    }
    if cleaned.len() % 2 != 0 {
        return Err(Error::invalid(
            "hex entropy needs an even number of digits (two per byte)",
        ));
    }
    hex::decode(&cleaned).map_err(|error| Error::invalid(format!("not valid hex: {error}")))
}

/// Parses `x,y,t;x,y,t` pointer samples and returns how many were collected.
pub fn parse_mouse_samples(payload: &str) -> Result<Vec<[f64; 3]>> {
    let mut samples = Vec::new();
    for chunk in payload.split(';') {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let mut parts = chunk.split(',');
        let x = parts.next().and_then(|v| v.trim().parse::<f64>().ok());
        let y = parts.next().and_then(|v| v.trim().parse::<f64>().ok());
        let t = parts.next().and_then(|v| v.trim().parse::<f64>().ok());
        match (x, y, t) {
            (Some(x), Some(y), Some(t)) => samples.push([x, y, t]),
            _ => return Err(Error::invalid("mouse samples must look like x,y,t;x,y,t")),
        }
    }
    if samples.is_empty() {
        return Err(Error::invalid("move the pointer to collect entropy first"));
    }
    Ok(samples)
}

/// Conservative bit estimate per method — what the UI shows next to the input.
pub fn estimate_bits(method: EntropyMethod, payload: &str) -> f64 {
    match method {
        EntropyMethod::System => 0.0,
        // log2(6) ≈ 2.585 bit per fair roll.
        EntropyMethod::Dice => parse_dice(payload)
            .map(|rolls| rolls.len() as f64 * 6f64.log2())
            .unwrap_or(0.0)
            .floor(),
        // 1 bit per fair flip.
        EntropyMethod::Coin => parse_coin(payload)
            .map(|flips| flips.len() as f64)
            .unwrap_or(0.0),
        // 2 bit per sample — deliberately pessimistic, coordinates are correlated.
        EntropyMethod::Mouse => parse_mouse_samples(payload)
            .map(|samples| (samples.len() * 2) as f64)
            .unwrap_or(0.0),
        EntropyMethod::Hex => parse_hex(payload)
            .map(|bytes| (bytes.len() * 8) as f64)
            .unwrap_or(0.0),
    }
}

/// Turns a request into the exact entropy bytes for `word_count` words.
pub fn resolve(word_count: usize, request: &EntropyRequest) -> Result<ResolvedEntropy> {
    let target = entropy_bytes_for_word_count(word_count)?;

    if request.method == EntropyMethod::System {
        return Ok(ResolvedEntropy {
            bytes: csprng(target)?,
            source: "system".to_string(),
            user_bits: 0.0,
        });
    }

    let user_bits = estimate_bits(request.method, &request.payload);

    // For explicit hex bytes the length is the actionable complaint ("16 bytes expected"),
    // so it is checked before the generic 128-bit rule.
    if request.method == EntropyMethod::Hex && request.mode == EntropyMode::Replace {
        let bytes = parse_hex(&request.payload)?;
        if bytes.len() != target {
            return Err(Error::invalid(format!(
                "{word_count} words need exactly {target} bytes ({} hex digits) — you entered {} bytes",
                target * 2,
                bytes.len()
            )));
        }
    }

    // `replace` means the user is the only source — that is exactly the mode that must
    // refuse rather than guess.
    if request.mode == EntropyMode::Replace && user_bits < MIN_REPLACE_BITS {
        return Err(Error::invalid(format!(
            "“use only my entropy” needs at least {MIN_REPLACE_BITS:.0} bit — you are at {user_bits:.0} bit. Add more, or switch to “mix”."
        )));
    }

    let user_material: Vec<u8> = match request.method {
        EntropyMethod::Hex => parse_hex(&request.payload)?,
        EntropyMethod::Dice => format!(
            "dice:{}",
            parse_dice(&request.payload)?
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes(),
        EntropyMethod::Coin => format!(
            "coin:{}",
            parse_coin(&request.payload)?
                .iter()
                .map(|f| f.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes(),
        EntropyMethod::Mouse => format!(
            "mouse:{}",
            parse_mouse_samples(&request.payload)?
                .iter()
                .map(|[x, y, t]| format!("{x},{y},{t}"))
                .collect::<Vec<_>>()
                .join(";")
        )
        .into_bytes(),
        EntropyMethod::System => unreachable!("handled above"),
    };

    // Uniform output regardless of how the user typed the input (dice digits are not
    // uniformly distributed into bytes; SHA-256 of ≥128 bit of entropy is).
    let hashed = Sha256::digest(&user_material);

    let bytes = match request.mode {
        EntropyMode::Mix => {
            let mut out = csprng(target)?;
            for (index, byte) in out.iter_mut().enumerate() {
                *byte ^= hashed[index % hashed.len()];
            }
            out
        }
        EntropyMode::Replace => {
            if request.method == EntropyMethod::Hex {
                // "only my entropy" with explicit bytes means exactly those bytes.
                if user_material.len() != target {
                    return Err(Error::invalid(format!(
                        "{word_count} words need exactly {target} bytes ({} hex digits) — you entered {} bytes",
                        target * 2,
                        user_material.len()
                    )));
                }
                user_material
            } else {
                hashed[..target].to_vec()
            }
        }
    };

    Ok(ResolvedEntropy {
        bytes,
        source: format!(
            "{}+{}",
            method_name(request.method),
            mode_name(request.mode)
        ),
        user_bits,
    })
}

fn mode_name(mode: EntropyMode) -> &'static str {
    match mode {
        EntropyMode::Mix => "mix",
        EntropyMode::Replace => "replace",
    }
}

fn method_name(method: EntropyMethod) -> &'static str {
    match method {
        EntropyMethod::System => "system",
        EntropyMethod::Dice => "dice",
        EntropyMethod::Coin => "coin",
        EntropyMethod::Mouse => "mouse",
        EntropyMethod::Hex => "hex",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bip39::entropy_to_mnemonic;

    #[test]
    fn the_system_source_fills_the_requested_length() {
        let resolved = resolve(24, &EntropyRequest::default()).unwrap();
        assert_eq!(resolved.bytes.len(), 32);
        assert_eq!(resolved.source, "system");
        // Two draws must differ — a constant here would be the Coldcard bug.
        let second = resolve(24, &EntropyRequest::default()).unwrap();
        assert_ne!(resolved.bytes, second.bytes);
    }

    #[test]
    fn dice_are_parsed_from_free_text_and_estimates_are_conservative() {
        let rolls = parse_dice("4 1 6,6-3 2").unwrap();
        assert_eq!(rolls, vec![4, 1, 6, 6, 3, 2]);
        assert!(parse_dice("4 9").is_err());
        assert!(parse_dice("").is_err());
        // 6 rolls ≈ 15.5 bit
        assert_eq!(estimate_bits(EntropyMethod::Dice, "1 2 3 4 5 6"), 15.0);
    }

    #[test]
    fn coins_accept_digits_and_letters() {
        assert_eq!(parse_coin("h t 1 0 H").unwrap(), vec![1, 0, 1, 0, 1]);
        assert_eq!(estimate_bits(EntropyMethod::Coin, "1010"), 4.0);
    }

    #[test]
    fn hex_needs_an_even_number_of_digits() {
        assert_eq!(parse_hex("0x00ff10").unwrap(), vec![0x00, 0xff, 0x10]);
        assert!(parse_hex("abc").is_err());
        assert_eq!(estimate_bits(EntropyMethod::Hex, "00ff"), 16.0);
    }

    #[test]
    fn mouse_samples_are_counted_triples() {
        let samples = parse_mouse_samples("1,2,3;4,5,6").unwrap();
        assert_eq!(samples.len(), 2);
        assert!(parse_mouse_samples("1,2").is_err());
        assert_eq!(estimate_bits(EntropyMethod::Mouse, "1,2,3;4,5,6"), 4.0);
    }

    #[test]
    fn replace_mode_refuses_weak_user_entropy() {
        let request = EntropyRequest {
            method: EntropyMethod::Coin,
            mode: EntropyMode::Replace,
            payload: "1010".to_string(),
        };
        let error = resolve(12, &request).unwrap_err().to_string();
        assert!(error.contains("128"), "unexpected error: {error}");
    }

    #[test]
    fn replace_mode_with_hex_uses_exactly_those_bytes() {
        let request = EntropyRequest {
            method: EntropyMethod::Hex,
            mode: EntropyMode::Replace,
            payload: "00000000000000000000000000000000".to_string(),
        };
        let resolved = resolve(12, &request).unwrap();
        assert_eq!(resolved.bytes, vec![0u8; 16]);
        // Which is the official "abandon … about" vector — the whole point of the mode.
        assert_eq!(
            entropy_to_mnemonic(&resolved.bytes).unwrap(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
    }

    #[test]
    fn replace_mode_with_hex_rejects_the_wrong_length() {
        let request = EntropyRequest {
            method: EntropyMethod::Hex,
            mode: EntropyMode::Replace,
            payload: "00112233".to_string(),
        };
        let error = resolve(12, &request).unwrap_err().to_string();
        assert!(error.contains("16 bytes"), "unexpected error: {error}");
    }

    #[test]
    fn mix_mode_is_deterministic_in_the_user_part_but_not_in_the_output() {
        let request = EntropyRequest {
            method: EntropyMethod::Dice,
            mode: EntropyMode::Mix,
            payload: "1 2 3 4 5 6 1 2 3 4 5 6 1 2 3 4 5 6".to_string(),
        };
        let first = resolve(12, &request).unwrap();
        let second = resolve(12, &request).unwrap();
        assert_eq!(first.bytes.len(), 16);
        assert_ne!(first.bytes, second.bytes, "the CSPRNG must stay in the mix");
    }

    #[test]
    fn mix_mode_keeps_a_user_source_with_little_entropy_safe() {
        // One die roll contributes ~2.6 bit, far too little for `replace` — `mix` must work.
        let request = EntropyRequest {
            method: EntropyMethod::Dice,
            mode: EntropyMode::Mix,
            payload: "4".to_string(),
        };
        assert_eq!(resolve(12, &request).unwrap().bytes.len(), 16);
    }
}
