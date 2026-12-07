//! BIP-39: entropy ⇄ mnemonic and mnemonic → seed.
//!
//! Written against the specification, not against another implementation:
//! * entropy length 128/160/192/224/256 bit, checksum = first `ENT/32` bits of `SHA-256(entropy)`,
//! * 11-bit big-endian packing, MSB first,
//! * seed = `PBKDF2-HMAC-SHA512(password = mnemonic, salt = "mnemonic" + passphrase, 2048, 64 B)`,
//! * both mnemonic and passphrase are NFKD-normalised before they are used (BIP-39 requirement).
//!
//! The official BIP-39 wordlists are embedded at compile time so the binary cannot load a
//! different list at run time.

use crate::seal::SealedRegion;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Official BIP-39 wordlists supported by the generator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub enum MnemonicLanguage {
    #[default]
    English,
    Czech,
    Spanish,
    French,
    Italian,
    Japanese,
    Korean,
    Portuguese,
    ChineseSimplified,
    ChineseTraditional,
}

impl MnemonicLanguage {
    pub const ALL: [Self; 10] = [
        Self::English,
        Self::Czech,
        Self::Spanish,
        Self::French,
        Self::Italian,
        Self::Japanese,
        Self::Korean,
        Self::Portuguese,
        Self::ChineseSimplified,
        Self::ChineseTraditional,
    ];
}

/// Bundled lists are embedded in both native and WebAssembly builds.
struct Wordlist {
    words: Vec<&'static str>,
    indices: HashMap<&'static str, usize>,
}

static WORDLISTS: LazyLock<[Wordlist; 10]> = LazyLock::new(|| {
    [
        parse_wordlist(include_str!("../data/english.txt")),
        parse_wordlist(include_str!("../data/czech.txt")),
        parse_wordlist(include_str!("../data/spanish.txt")),
        parse_wordlist(include_str!("../data/french.txt")),
        parse_wordlist(include_str!("../data/italian.txt")),
        parse_wordlist(include_str!("../data/japanese.txt")),
        parse_wordlist(include_str!("../data/korean.txt")),
        parse_wordlist(include_str!("../data/portuguese.txt")),
        parse_wordlist(include_str!("../data/chinese_simplified.txt")),
        parse_wordlist(include_str!("../data/chinese_traditional.txt")),
    ]
});

fn parse_wordlist(contents: &'static str) -> Wordlist {
    let words: Vec<&'static str> = contents
        .split('\n')
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .collect();

    assert_eq!(words.len(), 2048, "wordlist must contain 2048 words");
    // Some official lists use language collation, so binary search would not preserve their indices.
    let indices: HashMap<&'static str, usize> = words
        .iter()
        .enumerate()
        .map(|(index, word)| (*word, index))
        .collect();
    assert_eq!(indices.len(), 2048, "wordlist must contain unique words");
    assert!(
        contents.nfkd().eq(contents.chars()),
        "wordlist must be stored in NFKD"
    );
    Wordlist { words, indices }
}

fn wordlist(language: MnemonicLanguage) -> &'static Wordlist {
    &WORDLISTS[language as usize]
}

/// Word counts BIP-39 allows.
pub const SUPPORTED_WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];

/// Seed length in bytes (512 bit), fixed by BIP-39.
pub const SEED_LEN: usize = 64;

/// PBKDF2 rounds mandated by BIP-39.
const PBKDF2_ROUNDS: u32 = 2048;

/// Entropy in bytes for a word count: 12 → 16, 15 → 20, 18 → 24, 21 → 28, 24 → 32.
pub fn entropy_bytes_for_word_count(word_count: usize) -> Result<usize> {
    match word_count {
        12 => Ok(16),
        15 => Ok(20),
        18 => Ok(24),
        21 => Ok(28),
        24 => Ok(32),
        other => Err(Error::invalid(format!(
            "unsupported word count {other} — use one of 12, 15, 18, 21, 24"
        ))),
    }
}

/// Word count that belongs to an entropy length (inverse of
/// [`entropy_bytes_for_word_count`]).
pub fn word_count_for_entropy(entropy: &[u8]) -> Result<usize> {
    match entropy.len() {
        16 => Ok(12),
        20 => Ok(15),
        24 => Ok(18),
        28 => Ok(21),
        32 => Ok(24),
        other => Err(Error::invalid(format!(
            "entropy must be 16, 20, 24, 28 or 32 bytes, got {other}"
        ))),
    }
}

/// Reads bit `index` MSB-first — the bit order BIP-39 mandates.
fn get_bit(data: &[u8], index: usize) -> u8 {
    (data[index / 8] >> (7 - (index % 8))) & 1
}

/// Encodes entropy as an English BIP-39 mnemonic.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String> {
    entropy_to_mnemonic_in_language(entropy, MnemonicLanguage::English)
}

/// Encodes entropy as a BIP-39 mnemonic in the selected wordlist.
pub fn entropy_to_mnemonic_in_language(
    entropy: &[u8],
    language: MnemonicLanguage,
) -> Result<String> {
    word_count_for_entropy(entropy)?;

    let checksum = Sha256::digest(entropy);
    let entropy_bits = entropy.len() * 8;
    // CS = ENT / 32 — 4 bit for 16 bytes … 8 bit for 32 bytes.
    let checksum_bits = entropy.len() / 4;
    let words = &wordlist(language).words;

    let mut out: Vec<&str> = Vec::with_capacity((entropy_bits + checksum_bits) / 11);
    for word in 0..(entropy_bits + checksum_bits) / 11 {
        let mut index = 0usize;
        for offset in 0..11 {
            let position = word * 11 + offset;
            let bit = if position < entropy_bits {
                get_bit(entropy, position)
            } else {
                get_bit(&checksum, position - entropy_bits)
            };
            index = (index << 1) | bit as usize;
        }
        out.push(words[index]);
    }
    Ok(out.join(" "))
}

/// Normalises a phrase the way BIP-39 requires: NFKD, unify whitespace (including the
/// ideographic space U+3000 found in the Japanese list), lowercase, single spaces.
pub fn normalize_mnemonic(mnemonic: &str) -> String {
    mnemonic
        .nfkd()
        .collect::<String>()
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Identifies the wordlist and decodes a phrase, verifying every word and its checksum.
pub fn detect_mnemonic(mnemonic: &str) -> Result<(Vec<u8>, MnemonicLanguage)> {
    let normalized = normalize_mnemonic(mnemonic);
    let words: Vec<&str> = normalized
        .split(' ')
        .filter(|word| !word.is_empty())
        .collect();

    if !SUPPORTED_WORD_COUNTS.contains(&words.len()) {
        return Err(Error::invalid(format!(
            "a mnemonic has 12, 15, 18, 21 or 24 words — got {}",
            words.len()
        )));
    }

    let candidates: Vec<MnemonicLanguage> = MnemonicLanguage::ALL
        .into_iter()
        .filter(|language| {
            let list = wordlist(*language);
            words.iter().all(|word| list.indices.contains_key(word))
        })
        .collect();

    if candidates.is_empty() {
        if let Some((position, word)) = words.iter().enumerate().find(|(_, word)| {
            MnemonicLanguage::ALL
                .iter()
                .all(|language| !wordlist(*language).indices.contains_key(*word))
        }) {
            return Err(Error::invalid(format!(
                "word {} ('{word}') is not in any official BIP-39 wordlist",
                position + 1
            )));
        }
        return Err(Error::invalid(
            "words do not belong to a single official BIP-39 wordlist".to_string(),
        ));
    }

    for language in candidates {
        if let Ok(entropy) = decode_words(&words, wordlist(language)) {
            return Ok((entropy, language));
        }
    }

    Err(Error::invalid(
        "checksum mismatch — a word is wrong, missing or out of order".to_string(),
    ))
}

/// Returns the unique list containing every supplied word, if there is one.
#[must_use]
pub fn language_for_mnemonic(mnemonic: &str) -> Option<MnemonicLanguage> {
    let normalized = normalize_mnemonic(mnemonic);
    let words: Vec<&str> = normalized
        .split(' ')
        .filter(|word| !word.is_empty())
        .collect();
    if words.is_empty() {
        return None;
    }

    let mut matching = MnemonicLanguage::ALL.into_iter().filter(|language| {
        let list = wordlist(*language);
        words.iter().all(|word| list.indices.contains_key(word))
    });
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

/// Decodes a mnemonic back into entropy, detecting its wordlist and verifying its checksum.
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>> {
    detect_mnemonic(mnemonic).map(|(entropy, _)| entropy)
}

fn decode_words(words: &[&str], list: &Wordlist) -> Result<Vec<u8>> {
    decode_words_with_indices(words, |word| list.indices.get(word).copied())
}

fn decode_words_with_indices(
    words: &[&str],
    mut index_for_word: impl FnMut(&str) -> Option<usize>,
) -> Result<Vec<u8>> {
    let total_bits = words.len() * 11;
    let entropy_bits = total_bits * 32 / 33;
    let checksum_bits = total_bits - entropy_bits;

    let mut bits = Vec::with_capacity(total_bits);
    for (position, word) in words.iter().enumerate() {
        let value = index_for_word(word).ok_or_else(|| {
            Error::invalid(format!(
                "word {} ('{word}') is not in the selected BIP-39 wordlist",
                position + 1
            ))
        })?;
        for offset in 0..11 {
            bits.push(((value >> (10 - offset)) & 1) as u8);
        }
    }

    let mut entropy = vec![0u8; entropy_bits / 8];
    for (index, byte) in entropy.iter_mut().enumerate() {
        for offset in 0..8 {
            *byte = (*byte << 1) | bits[index * 8 + offset];
        }
    }

    let checksum = Sha256::digest(&entropy);
    for offset in 0..checksum_bits {
        if get_bit(&checksum, offset) != bits[entropy_bits + offset] {
            return Err(Error::invalid("checksum mismatch".to_string()));
        }
    }

    Ok(entropy)
}

/// Whether an imported list can use BIP-39's indexed checksum format.
#[must_use]
pub fn custom_wordlist_is_bip39_compatible(words: &[String]) -> bool {
    if words.len() != 2048 {
        return false;
    }

    let mut seen = std::collections::HashSet::with_capacity(words.len());
    words.iter().all(|word| {
        !word.is_empty()
            && word.nfkd().eq(word.chars())
            && word == &word.to_lowercase()
            && !word.chars().any(char::is_whitespace)
            && seen.insert(word.as_str())
    })
}

/// Decodes with a caller-supplied BIP-39-compatible wordlist and verifies its checksum.
pub fn mnemonic_to_entropy_with_custom_wordlist(
    mnemonic: &str,
    custom_words: &[String],
) -> Result<Vec<u8>> {
    if !custom_wordlist_is_bip39_compatible(custom_words) {
        return Err(Error::invalid(
            "the imported wordlist is not BIP-39-compatible".to_string(),
        ));
    }

    let normalized = normalize_mnemonic(mnemonic);
    let words: Vec<&str> = normalized
        .split(' ')
        .filter(|word| !word.is_empty())
        .collect();
    if !SUPPORTED_WORD_COUNTS.contains(&words.len()) {
        return Err(Error::invalid(format!(
            "a mnemonic has 12, 15, 18, 21 or 24 words — got {}",
            words.len()
        )));
    }

    let indices: HashMap<&str, usize> = custom_words
        .iter()
        .enumerate()
        .map(|(index, word)| (word.as_str(), index))
        .collect();
    decode_words_with_indices(&words, |word| indices.get(word).copied())
}

/// Whether every word in a phrase appears in an arbitrary imported wordlist.
#[must_use]
pub fn mnemonic_words_are_in_custom_wordlist(mnemonic: &str, custom_words: &[String]) -> bool {
    let normalized = normalize_mnemonic(mnemonic);
    let words: Vec<&str> = normalized
        .split(' ')
        .filter(|word| !word.is_empty())
        .collect();
    let entries: std::collections::HashSet<String> = custom_words
        .iter()
        .map(|word| normalize_mnemonic(word))
        .collect();
    words.iter().all(|word| entries.contains(*word))
}

/// Derives the 64-byte BIP-39 seed from a phrase and an optional passphrase.
///
/// The word count is validated (PBKDF2 would happily eat anything); the checksum is *not*
/// checked here, because that is [`mnemonic_to_entropy`]'s job and callers may deliberately
/// accept a phrase they validated elsewhere.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Result<[u8; SEED_LEN]> {
    let normalized = Zeroizing::new(normalize_mnemonic(mnemonic));
    let word_count = normalized
        .split(' ')
        .filter(|word| !word.is_empty())
        .count();
    if !SUPPORTED_WORD_COUNTS.contains(&word_count) {
        return Err(Error::invalid(format!(
            "a mnemonic has 12, 15, 18, 21 or 24 words — got {word_count}"
        )));
    }

    // BIP-39: salt = "mnemonic" + passphrase, both NFKD.
    let normalized_passphrase = Zeroizing::new(passphrase.nfkd().collect::<String>());
    let mut salt = Zeroizing::new(String::with_capacity(8 + normalized_passphrase.len()));
    salt.push_str("mnemonic");
    salt.push_str(&normalized_passphrase);
    let mut seed = [0u8; SEED_LEN];
    pbkdf2::pbkdf2_hmac::<Sha512>(
        normalized.as_bytes(),
        salt.as_bytes(),
        PBKDF2_ROUNDS,
        &mut seed,
    );
    Ok(seed)
}

/// The same seed, but in a page of its own: pinned in RAM and — where the kernel allows it —
/// sealed so its bounds can never change again (see [`crate::seal`]).
///
/// The stack copy that PBKDF2 writes is overwritten before returning, so the secret does not stay
/// behind in a stack frame that the next call would reuse. Callers that only need the seed once
/// should use this instead of [`mnemonic_to_seed`]; the cost is one 4 KiB page per call that is
/// never returned to the allocator (that is what sealing means).
pub fn mnemonic_to_sealed_seed(mnemonic: &str, passphrase: &str) -> Result<SealedRegion> {
    let mut seed = mnemonic_to_seed(mnemonic, passphrase)?;
    let region = SealedRegion::new(&seed);
    crate::seal::zero(&mut seed);
    Ok(region)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official BIP-39 test vector (`vectors.json`, "english", passphrase "TREZOR").
    #[test]
    fn zero_entropy_yields_the_official_phrase_and_seed() {
        let entropy = [0u8; 16];
        let phrase = entropy_to_mnemonic(&entropy).unwrap();
        assert_eq!(
            phrase,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), entropy);

        let seed = mnemonic_to_seed(&phrase, "TREZOR").unwrap();
        assert_eq!(
            hex::encode(seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    /// Second official vector: `7f7f…7f` → "legal winner thank year wave sausage worth useful legal winner thank yellow".
    #[test]
    fn all_ones_entropy_matches_the_official_vector() {
        let entropy = [0x7fu8; 16];
        let phrase = entropy_to_mnemonic(&entropy).unwrap();
        assert_eq!(
            phrase,
            "legal winner thank year wave sausage worth useful legal winner thank yellow"
        );
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), entropy);
    }

    /// 256-bit entropy vector: the longest phrase must round-trip too.
    #[test]
    fn twenty_four_words_round_trip() {
        let entropy: Vec<u8> = (0u8..32).collect();
        let phrase = entropy_to_mnemonic(&entropy).unwrap();
        assert_eq!(phrase.split(' ').count(), 24);
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), entropy);
    }

    #[test]
    fn a_changed_word_breaks_the_checksum() {
        let mut phrase = entropy_to_mnemonic(&[0u8; 16]).unwrap();
        phrase = phrase.replace("about", "abandon");
        let error = mnemonic_to_entropy(&phrase).unwrap_err().to_string();
        assert!(error.contains("checksum"), "unexpected error: {error}");
    }

    #[test]
    fn a_custom_2048_wordlist_checks_the_checksum_by_index() {
        let english = wordlist(MnemonicLanguage::English);
        let custom: Vec<String> = english
            .words
            .iter()
            .rev()
            .map(|word| (*word).to_string())
            .collect();
        let entropy = [0u8; 16];
        let english_phrase = entropy_to_mnemonic(&entropy).unwrap();
        let custom_phrase = english_phrase
            .split(' ')
            .map(|word| {
                let index = english.indices[word];
                custom[index].as_str()
            })
            .collect::<Vec<_>>()
            .join(" ");

        assert!(custom_wordlist_is_bip39_compatible(&custom));
        assert_eq!(
            mnemonic_to_entropy_with_custom_wordlist(&custom_phrase, &custom).unwrap(),
            entropy
        );
    }

    #[test]
    fn custom_wordlist_requires_2048_unique_nfkd_lowercase_words_for_checksum() {
        let words = vec!["word".to_string(); 2048];
        assert!(!custom_wordlist_is_bip39_compatible(&words));
        assert!(!custom_wordlist_is_bip39_compatible(&vec![
            "Word"
                .to_string();
            2048
        ]));
        assert!(!custom_wordlist_is_bip39_compatible(&vec![
            "é".to_string();
            2048
        ]));
    }

    #[test]
    fn unknown_words_are_named_with_their_position() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zzzz";
        let error = mnemonic_to_entropy(phrase).unwrap_err().to_string();
        assert!(error.contains("word 12"), "unexpected error: {error}");
        assert!(error.contains("zzzz"), "unexpected error: {error}");
    }

    #[test]
    fn the_english_wordlist_is_the_official_one() {
        let list = wordlist(MnemonicLanguage::English);
        assert_eq!(list.words.len(), 2048);
        assert_eq!(list.words[0], "abandon");
        assert_eq!(list.words[2047], "zoo");
        assert!(list.indices.contains_key("length"));
        assert!(list.indices.contains_key("zebra"));
    }

    #[test]
    fn every_bundled_wordlist_is_valid_and_nfkd() {
        for language in MnemonicLanguage::ALL {
            let list = wordlist(language);
            assert_eq!(list.words.len(), 2048, "{language:?}");
            assert_eq!(list.indices.len(), 2048, "{language:?} has duplicates");
            for word in &list.words {
                assert_eq!(
                    *word,
                    word.nfkd().collect::<String>(),
                    "{language:?}: {word}"
                );
            }
        }
    }

    #[test]
    fn every_official_wordlist_round_trips_and_is_detected() {
        let entropy: Vec<u8> = (0u8..16).collect();
        for language in MnemonicLanguage::ALL {
            let phrase = entropy_to_mnemonic_in_language(&entropy, language).unwrap();
            let (decoded, detected) = detect_mnemonic(&phrase).unwrap();
            assert_eq!(decoded, entropy, "{language:?}");
            assert_eq!(detected, language, "{language:?}");
        }
    }

    #[test]
    fn japanese_ideographic_spaces_are_normalized() {
        let phrase = entropy_to_mnemonic_in_language(&[0u8; 16], MnemonicLanguage::Japanese)
            .unwrap()
            .replace(' ', "\u{3000}");
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), [0u8; 16]);
    }

    #[test]
    fn seed_is_case_and_whitespace_insensitive() {
        let clean = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let messy = "  ABANDON   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon   about ";
        assert_eq!(
            mnemonic_to_seed(clean, "TREZOR").unwrap(),
            mnemonic_to_seed(messy, "TREZOR").unwrap()
        );
    }

    /// NFKD is required by BIP-39 and is easy to forget: `é` (U+00E9) and `e` + U+0301 must
    /// produce the same seed.
    #[test]
    fn passphrases_are_nfkd_normalised() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let composed = mnemonic_to_seed(phrase, "café").unwrap();
        let decomposed = mnemonic_to_seed(phrase, "cafe\u{0301}").unwrap();
        assert_eq!(composed, decomposed);
        assert_ne!(
            composed,
            mnemonic_to_seed(phrase, "cafe").unwrap(),
            "the accent has to change the seed"
        );
    }

    #[test]
    fn word_counts_and_entropy_lengths_agree() {
        for word_count in SUPPORTED_WORD_COUNTS {
            let bytes = entropy_bytes_for_word_count(word_count).unwrap();
            assert_eq!(
                word_count_for_entropy(&vec![0u8; bytes]).unwrap(),
                word_count
            );
            let phrase = entropy_to_mnemonic(&vec![0u8; bytes]).unwrap();
            assert_eq!(phrase.split(' ').count(), word_count);
        }
        assert!(entropy_bytes_for_word_count(13).is_err());
        assert!(entropy_to_mnemonic(&[0u8; 15]).is_err());
    }
}
