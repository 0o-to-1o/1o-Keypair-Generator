/**
 * The BIP-39 lists shared with the Rust core. Both sides embed the same official source files.
 */
import chineseSimplifiedRaw from '../../core-rust/data/chinese_simplified.txt?raw';
import chineseTraditionalRaw from '../../core-rust/data/chinese_traditional.txt?raw';
import czechRaw from '../../core-rust/data/czech.txt?raw';
import englishRaw from '../../core-rust/data/english.txt?raw';
import frenchRaw from '../../core-rust/data/french.txt?raw';
import italianRaw from '../../core-rust/data/italian.txt?raw';
import japaneseRaw from '../../core-rust/data/japanese.txt?raw';
import koreanRaw from '../../core-rust/data/korean.txt?raw';
import portugueseRaw from '../../core-rust/data/portuguese.txt?raw';
import spanishRaw from '../../core-rust/data/spanish.txt?raw';
import type { MnemonicLanguage } from './keypair-api.ts';

export const MNEMONIC_LANGUAGES: readonly { id: MnemonicLanguage; label: string }[] = [
  { id: 'english', label: 'English' },
  { id: 'czech', label: 'Čeština' },
  { id: 'spanish', label: 'Español' },
  { id: 'french', label: 'Français' },
  { id: 'italian', label: 'Italiano' },
  { id: 'japanese', label: '日本語' },
  { id: 'korean', label: '한국어' },
  { id: 'portuguese', label: 'Português' },
  { id: 'chinese_simplified', label: '简体中文' },
  { id: 'chinese_traditional', label: '繁體中文' },
];

export interface ImportedWordlist {
  words: readonly string[];
  apiWords: readonly string[];
  bip39Compatible: boolean;
  issue: 'count' | 'duplicates' | 'normalization' | null;
}

const MAX_WORDLIST_BYTES = 1_000_000;
const MAX_WORDLIST_ENTRIES = 16_384;

export function parseCustomWordlist(raw: string): ImportedWordlist {
  if (new TextEncoder().encode(raw).byteLength > MAX_WORDLIST_BYTES) {
    throw new Error('The custom wordlist file is too large.');
  }
  if (raw.startsWith('\uFEFF')) {
    throw new Error('The custom wordlist must not start with a byte-order mark.');
  }

  const entries = raw.split(/\s+/u).filter(Boolean);
  if (entries.length === 0) {
    throw new Error('The custom wordlist is empty.');
  }
  if (entries.length > MAX_WORDLIST_ENTRIES) {
    throw new Error(`The custom wordlist has more than ${MAX_WORDLIST_ENTRIES} entries.`);
  }

  const words = entries.map(normalizeWord);
  const unique = new Set(words);
  const hasNormalizedEntries = entries.every(entry => entry === entry.normalize('NFKD').toLowerCase());
  const issue: ImportedWordlist['issue'] =
    words.length !== 2048
      ? 'count'
      : unique.size !== words.length
        ? 'duplicates'
        : !hasNormalizedEntries
          ? 'normalization'
          : null;

  return { words, apiWords: entries, bip39Compatible: issue === null, issue };
}

function parseWordlist(raw: string): readonly string[] {
  return raw
    .split('\n')
    .map(word => word.trim())
    .filter(word => word.length > 0);
}

export const WORDLISTS: Readonly<Record<MnemonicLanguage, readonly string[]>> = {
  english: parseWordlist(englishRaw),
  czech: parseWordlist(czechRaw),
  spanish: parseWordlist(spanishRaw),
  french: parseWordlist(frenchRaw),
  italian: parseWordlist(italianRaw),
  japanese: parseWordlist(japaneseRaw),
  korean: parseWordlist(koreanRaw),
  portuguese: parseWordlist(portugueseRaw),
  chinese_simplified: parseWordlist(chineseSimplifiedRaw),
  chinese_traditional: parseWordlist(chineseTraditionalRaw),
};

const WORD_SETS: Readonly<Record<MnemonicLanguage, ReadonlySet<string>>> = {
  english: new Set(WORDLISTS.english),
  czech: new Set(WORDLISTS.czech),
  spanish: new Set(WORDLISTS.spanish),
  french: new Set(WORDLISTS.french),
  italian: new Set(WORDLISTS.italian),
  japanese: new Set(WORDLISTS.japanese),
  korean: new Set(WORDLISTS.korean),
  portuguese: new Set(WORDLISTS.portuguese),
  chinese_simplified: new Set(WORDLISTS.chinese_simplified),
  chinese_traditional: new Set(WORDLISTS.chinese_traditional),
};

export function normalizeWord(word: string): string {
  return word.normalize('NFKD').trim().toLowerCase();
}

export function isWord(word: string, language: MnemonicLanguage): boolean {
  return WORD_SETS[language].has(normalizeWord(word));
}

export function suggest(prefix: string, language: MnemonicLanguage): string[] {
  const needle = normalizeWord(prefix);
  if (!needle) {
    return [];
  }
  return WORDLISTS[language].filter(word => word.startsWith(needle));
}

export function isCustomWord(word: string, words: readonly string[]): boolean {
  return words.includes(normalizeWord(word));
}

export function suggestCustomWord(prefix: string, words: readonly string[]): string[] {
  const needle = normalizeWord(prefix);
  if (!needle) {
    return [];
  }
  return words.filter(word => word.startsWith(needle));
}

export function inferLanguage(words: readonly string[], preferred: MnemonicLanguage): MnemonicLanguage {
  const normalized = words.map(normalizeWord).filter(Boolean);
  if (normalized.length === 0) {
    return preferred;
  }

  const candidates = MNEMONIC_LANGUAGES.map(language => language.id).filter(language =>
    normalized.every(word => WORD_SETS[language].has(word)),
  );
  if (candidates.includes(preferred)) {
    return preferred;
  }
  return candidates[0] ?? preferred;
}
