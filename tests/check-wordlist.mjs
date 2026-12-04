#!/usr/bin/env node
/**
 * check-wordlist.mjs — validates a wordlist before it serves as a seed source.
 *
 * A wordlist is a **register**: every line is a number (line 1 = 0, line 2 = 1, …).
 * Duplicate entries are therefore not a cosmetic flaw but a defect — two numbers point
 * at the same word, and whoever uses the list to recover a phrase lands on the
 * wrong one. Just as bad: a count other than 2048, because then every 11-bit draw
 * is off.
 *
 * Checked:
 *   1. exactly `--count` entries (default 2048),
 *   2. no empty entry (blank lines at the end are allowed, in the middle they are not),
 *   3. **every entry exactly once** — compared case-insensitively, because the app normalizes
 *      words on load (`src/services/wordlist.ts`),
 *   4. warnings: upper-case letters, whitespace around an entry, and two entries sharing the
 *      same first four characters (the generator's completion cannot tell them apart then).
 *
 * Usage:
 *   node tests/check-wordlist.mjs                       # every bundled list
 *   node tests/check-wordlist.mjs <file> [<file> …]
 *   node tests/check-wordlist.mjs --count 1024 <file>   # a different length
 *
 * Exit: 0 = all good (warnings allowed), 1 = defect, 2 = usage error.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';

const DATA_DIR = resolve(import.meta.dirname, '..', 'core-rust', 'data');
const DEFAULT_LISTS = readdirSync(DATA_DIR)
  .filter(file => file.endsWith('.txt'))
  .sort()
  .map(file => resolve(DATA_DIR, file));
const DEFAULT_COUNT = 2048;
const PREFIX_LENGTH = 4;

const USAGE = `usage: node tests/check-wordlist.mjs [--count <n>] [<file> …]
  without a file: checks every bundled list in ${DATA_DIR}`;

const files = [];
let expected = DEFAULT_COUNT;
/** How many messages are shown per file — the rest is counted, not printed. */
const MAX_SHOWN = 20;

const args = process.argv.slice(2);
for (let index = 0; index < args.length; index += 1) {
  const arg = args[index];
  if (arg === '--help' || arg === '-h') {
    console.log(USAGE);
    process.exit(0);
  }
  if (arg === '--count') {
    const value = Number(args[index + 1]);
    index += 1;
    if (!Number.isInteger(value) || value <= 0) {
      console.error(`[wordlist] --count needs a positive integer (got "${args[index]}")`);
      process.exit(2);
    }
    expected = value;
    continue;
  }
  if (arg.startsWith('-')) {
    console.error(`[wordlist] unknown option "${arg}"\n${USAGE}`);
    process.exit(2);
  }
  files.push(arg);
}

if (files.length === 0) {
  files.push(...DEFAULT_LISTS);
}

/**
 * @typedef {{ file: string, count: number, problems: string[], warnings: string[] }} Report
 */

/**
 * The file as **bytes**, decoded as strict UTF-8.
 *
 * BIP-39 is explicit about the encoding: "The wordlist can contain native characters, but they
 * must be encoded in UTF-8 using Normalization Form Compatibility Decomposition (NFKD)." A
 * `readFileSync(file, 'utf8')` would silently turn invalid bytes into U+FFFD and then report a
 * clean list — `TextDecoder` with `fatal: true` refuses instead.
 *
 * @param {string} file
 * @returns {{ text: string } | { problem: string }}
 */
function readStrictUtf8(file) {
  let bytes;
  try {
    bytes = readFileSync(file);
  } catch (error) {
    return { problem: `not readable: ${error.message}` };
  }
  try {
    // `ignoreBOM: true` keeps the mark in the string — otherwise `TextDecoder` silently eats it
    // and this check could never fire.
    return { text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
  } catch {
    return { problem: 'not valid UTF-8 (BIP-39 needs UTF-8, NFKD)' };
  }
}

/** @param {string} file @returns {Report} */
function check(file) {
  const problems = [];
  const warnings = [];

  const read = readStrictUtf8(file);
  if ('problem' in read) {
    return { file, count: 0, problems: [read.problem], warnings };
  }
  let text = read.text;

  // A byte-order mark is legal UTF-8 and would become part of the first word.
  if (text.startsWith('\uFEFF')) {
    problems.push('starts with a byte-order mark (BOM) — the first word would carry it');
    text = text.slice(1);
  }
  if (text.includes('\r')) {
    warnings.push('contains carriage returns (CRLF) — usable, but LF is the house format');
  }
  if (/\t/.test(text)) {
    warnings.push('contains tab characters');
  }
  if (text.normalize('NFKD') !== text) {
    problems.push('not NFKD — BIP-39 hashes the mnemonic in NFKD, so this list would derive foreign seeds');
  }

  const lines = text.split(/\r?\n/);
  const firstSeen = new Map();
  const firstPrefix = new Map();
  const lastUsedLine = lines.reduce((last, line, index) => (line.trim() === '' ? last : index), -1);
  let count = 0;

  lines.forEach((line, index) => {
    const word = line.trim();
    if (word === '') {
      if (index < lastUsedLine) {
        warnings.push(`line ${index + 1}: blank line in the middle of the list`);
      }
      return;
    }

    count += 1;
    const key = word.toLowerCase();

    if (word !== key) {
      warnings.push(`line ${index + 1}: "${word}" is not lower case`);
    }
    if (line !== word) {
      warnings.push(`line ${index + 1}: whitespace around "${word}"`);
    }

    const previous = firstSeen.get(key);
    if (previous !== undefined) {
      problems.push(`line ${index + 1}: "${word}" appears twice (first on line ${previous})`);
    } else {
      firstSeen.set(key, index + 1);
    }

    const prefix = key.slice(0, PREFIX_LENGTH);
    const prefixTwin = firstPrefix.get(prefix);
    if (prefixTwin !== undefined && prefixTwin !== key) {
      warnings.push(`line ${index + 1}: "${word}" shares its first ${PREFIX_LENGTH} characters with "${prefixTwin}"`);
    } else if (prefixTwin === undefined) {
      firstPrefix.set(prefix, key);
    }
  });

  if (count !== expected) {
    problems.push(`${count} entries, expected ${expected}`);
  }

  return { file, count, problems, warnings };
}

const reports = files.map(check);
let failed = false;

for (const report of reports) {
  const label = basename(report.file);
  if (report.problems.length === 0) {
    console.log(`[wordlist] OK — ${label}: ${report.count} entries, all unique`);
  } else {
    failed = true;
    console.error(`[wordlist] DEFECT — ${label}`);
    for (const problem of report.problems.slice(0, MAX_SHOWN)) {
      console.error(`  ✗ ${problem}`);
    }
    if (report.problems.length > MAX_SHOWN) {
      console.error(`  ✗ … ${report.problems.length - MAX_SHOWN} more defect(s)`);
    }
  }
  for (const warning of report.warnings.slice(0, MAX_SHOWN)) {
    console.warn(`  ! ${warning}`);
  }
  if (report.warnings.length > MAX_SHOWN) {
    console.warn(`  ! … ${report.warnings.length - MAX_SHOWN} more warning(s)`);
  }
}

process.exit(failed ? 1 : 0);
