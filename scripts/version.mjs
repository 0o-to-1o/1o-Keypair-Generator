/**
 * Version bumps for every place that carries one.
 *
 *   node scripts/version.mjs list
 *   node scripts/version.mjs up patch app shell
 *   node scripts/version.mjs up minor all
 *   node scripts/version.mjs set 0.2.0 app core shell
 *   Add `--dry-run` to see the table without writing.
 *
 * Four files carry a version and they mean different things:
 *
 *  * `app`   — `package.json`: the **release** version. `scripts/publish-downloads.mjs` and
 *              `build-portable.mjs` name artefacts and the release folder after it.
 *  * `core`  — `core-rust/Cargo.toml`: the crypto crate. Its `CARGO_PKG_VERSION` is what the UI
 *              reports ("app"/"core" in the footer), in the shell and in the browser.
 *  * `shell` — `src-tauri/Cargo.toml`: desktop/Android app metadata. Tauri reads the version from
 *              here (`tauri.conf.json` has none), so it becomes the `.exe` file properties and —
 *              via `scripts/android-version.mjs` — the APK's `versionName`/`versionCode`.
 *  * `wasm`  — `wasm/Cargo.toml`: the browser transport crate (not shown anywhere).
 *
 * Bumping one of them by hand and forgetting the others is how an APK gets stamped `0.1.0` while
 * the download page promises `0.2.0` — so `version:list` prints all four, and the bump prints the
 * ones it did **not** touch.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** `all` is resolved to this order, so the output reads app → core → shell → wasm. */
const SERVICES = [
  {
    name: 'app',
    file: 'package.json',
    kind: 'json',
    meaning: 'release version — artefact and folder names',
  },
  {
    name: 'core',
    file: 'core-rust/Cargo.toml',
    kind: 'cargo',
    meaning: 'crypto crate — the version the UI reports',
  },
  {
    name: 'shell',
    file: 'src-tauri/Cargo.toml',
    kind: 'cargo',
    meaning: 'exe metadata + APK versionName/versionCode',
  },
  {
    name: 'wasm',
    file: 'wasm/Cargo.toml',
    kind: 'cargo',
    meaning: 'browser transport crate',
  },
];

const LEVELS = ['patch', 'minor', 'major'];
const VERSION = /^(\d+)\.(\d+)\.(\d+)$/;

const argv = process.argv.slice(2);
const dryRun = argv.includes('--dry-run');
const words = argv.filter(argument => !argument.startsWith('--'));
const [command, ...rest] = words;

const pad = (text, width) => text.padEnd(width);
const byName = name => SERVICES.find(service => service.name === name);

function usage() {
  console.log(`usage:
  node scripts/version.mjs list
  node scripts/version.mjs up <${LEVELS.join('|')}> <service…|all>
  node scripts/version.mjs set <version> <service…|all>

services (${SERVICES.map(service => service.name).join(', ')}):
${SERVICES.map(service => `  ${pad(service.name, 6)} ${pad(service.file, 22)} ${service.meaning}`).join('\n')}

Flags: --dry-run`);
}

function readVersion(service) {
  const text = readFileSync(resolve(root, service.file), 'utf8');
  if (service.kind === 'json') {
    return JSON.parse(text).version;
  }
  // Only the `[package]` section — a dependency could carry its own `version = "…"`.
  const start = text.indexOf('[package]');
  if (start === -1) throw new Error(`${service.file} has no [package] section`);
  const end = text.indexOf('\n[', start + 1);
  const body = text.slice(start, end === -1 ? text.length : end);
  const found = body.match(/^\s*version\s*=\s*"([^"]+)"/m);
  if (!found) throw new Error(`${service.file} has no version in [package]`);
  return found[1];
}

function writeVersion(service, next) {
  const path = resolve(root, service.file);
  // `version:set … all` aims every file at **one** number, so some of them are already there —
  // that is the normal case, not a broken writer (measured 2026-11-18: `set 0.4.2 all` aborted on
  // the first file that happened to carry 0.4.2 already, leaving the rest unwritten).
  if (readVersion(service) === next) return false;
  const text = readFileSync(path, 'utf8');
  let updated;
  if (service.kind === 'json') {
    const data = JSON.parse(text);
    data.version = next;
    // Same shape Prettier produces (2 spaces, trailing newline), so a bump never reflows the file.
    updated = `${JSON.stringify(data, null, 2)}\n`;
  } else {
    const start = text.indexOf('[package]');
    const end = text.indexOf('\n[', start + 1);
    const body = text.slice(start, end === -1 ? text.length : end);
    updated = text.replace(body, body.replace(/^(\s*version\s*=\s*")[^"]+(")/m, `$1${next}$2`));
  }
  if (updated === text) throw new Error(`${service.file} did not change — check the writer`);
  writeFileSync(path, updated);
}

function bump(version, level) {
  const [, major, minor, patch] = version.match(VERSION) ?? [];
  if (major === undefined) {
    throw new Error(`"${version}" is not a plain major.minor.patch version`);
  }
  const [a, b, c] = [Number(major), Number(minor), Number(patch)];
  if (level === 'major') return `${a + 1}.0.0`;
  if (level === 'minor') return `${a}.${b + 1}.0`;
  return `${a}.${b}.${c + 1}`;
}

/** `all`, or the named services in the order the services are declared. */
function select(names) {
  if (names.includes('all')) return SERVICES;
  const unknown = names.filter(name => !byName(name));
  if (unknown.length > 0) {
    console.error(`[version] unknown service: ${unknown.join(', ')}`);
    console.error(`[version] valid: ${SERVICES.map(service => service.name).join(', ')} — or \`all\``);
    process.exit(2);
  }
  return SERVICES.filter(service => names.includes(service.name));
}

function readVersions() {
  return new Map(SERVICES.map(service => [service.name, readVersion(service)]));
}

/**
 * `plan` is what this run *will* write (dry run) or just wrote; `current` is what the files say
 * now. The plan wins for the printed number, so a dry run shows `0.1.1 ← 0.1.0` like a real run.
 */
function table(current, plan, note, annotate = true) {
  const width = Math.max(...SERVICES.map(service => service.file.length));
  for (const service of SERVICES) {
    const from = plan?.get(service.name)?.from;
    const shown = plan?.get(service.name)?.to ?? current.get(service.name);
    const line = `${pad(service.name, 6)} ${pad(service.file, width)} ${shown}`;
    if (!annotate) console.log(`[version] ${line}`);
    else if (from !== undefined && from !== shown) console.log(`[version] ${line}  ← ${from}`);
    else console.log(`[version] ${line}  (unchanged)`);
  }
  if (note) console.log(`[version] ${note}`);
}

try {
  if (!command || command === 'help' || argv.includes('--help')) {
    usage();
    // `help`/`--help` is a request, a missing command is a mistake.
    process.exit(argv.includes('--help') || command === 'help' ? 0 : 2);
  }

  if (command === 'list') {
    const current = readVersions();
    table(current, null, undefined, false);
    const distinct = new Set(current.values());
    console.log(
      distinct.size === 1
        ? '[version] all four carry the same number'
        : `[version] note: the numbers differ (${[...current].map(([name, version]) => `${name} ${version}`).join(', ')})`,
    );
    process.exit(0);
  }

  if (command === 'up' || command === 'set') {
    const target = rest.shift();
    if (!target) {
      console.error(
        command === 'up'
          ? `[version] up needs a level: ${LEVELS.join(', ')}`
          : '[version] set needs a version, e.g. 0.2.0',
      );
      process.exit(2);
    }
    if (rest.length === 0) {
      console.error('[version] no service given — name one, several, or `all`');
      console.error('[version] node scripts/version.mjs up patch app core shell');
      process.exit(2);
    }
    if (command === 'up' && !LEVELS.includes(target)) {
      console.error(`[version] unknown level "${target}" — ${LEVELS.join(', ')}`);
      process.exit(2);
    }
    if (command === 'set' && !VERSION.test(target)) {
      console.error(`[version] "${target}" is not a plain major.minor.patch version`);
      process.exit(2);
    }

    const selected = select(rest);
    const plan = new Map();
    for (const service of selected) {
      const from = readVersion(service);
      const to = command === 'up' ? bump(from, target) : target;
      plan.set(service.name, { from, to });
      if (!dryRun) writeVersion(service, to);
    }
    if (dryRun) console.log('[version] dry run — nothing written');
    table(readVersions(), plan, 'rebuild for it to show up: `npm run desktop:portable` / `npm run android:build`');
    process.exit(0);
  }

  console.error(`[version] unknown command "${command}"`);
  usage();
  process.exit(2);
} catch (error) {
  console.error(`[version] ${error.message}`);
  process.exit(1);
}
