/**
 * `node scripts/sign-windows.mjs <file.exe>` — Authenticode-sign a Windows binary and verify it.
 *
 * Why this exists: an unsigned `.exe` is **"Unbekannter Herausgeber"** in SmartScreen and in the
 * UAC dialog, and its properties tab shows no signature at all. Signing is a fact we must not
 * claim lightly, so this script never pretends: it fails closed when there is no certificate, and
 * it verifies what it just signed (`signtool verify /pa`).
 *
 * **What a signature does and does not do**
 *  - It proves the file is the one we built and has not been modified since (tamper evidence).
 *  - With a certificate from a **public CA** (OV/EV) or **Azure Trusted Signing**, Windows stops
 *    saying "unknown publisher". EV certificates have SmartScreen reputation immediately; OV
 *    certificates build it while the download count grows — the first downloads still warn.
 *  - With a **self-signed** certificate (`scripts/secrets/create-windows-signing-cert.ps1` in the
 *    0o repo) SmartScreen keeps warning: Windows cannot verify who we are. `signtool verify /pa`
 *    passes on machines that trust the certificate, and nothing else changes.
 *
 * Certificate lookup — **two routes**, the first one is the one to prefer:
 *
 *  1. **Store, by thumbprint** — `--thumbprint <hex>` or `$env:SIGNING_CERT_THUMBPRINT`, with
 *     `--machine` / `$env:SIGNING_CERT_MACHINE=1` for the machine store. `signtool sign /sha1 …`
 *     needs **no password and no key file**: the private key never leaves the store, nothing lands
 *     on a command line another local user could read, nothing is written to the temp directory.
 *     CI uses this route — `build-test.yml` imports the PFX and passes the thumbprint.
 *  2. **PFX file** — `--cert <file.pfx>` or `$env:SIGNING_CERT_PATH`, or `$env:SIGNING_CERT` (the
 *     `.pfx` as Base64, unpacked into the user temp directory). Password: `--cert-pass <pw>`, else
 *     `$env:SIGNING_CERT_PASSWORD`, else a `WINDOWS_CERT_PASSWORD` file next to the certificate.
 *     `signtool` takes that password as a **command-line argument** here, which is visible to other
 *     local users while the call runs — that is the reason route 1 exists.
 *
 * **Where the material lives is not part of this file.** Set the environment or pass a path; the
 * script knows no repository-relative secret directory, so it cannot become a map of a disk.
 * Never asked interactively — an unattended build would hang.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { findSignTool } from './lib/signtool.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

const has = name => args.includes(`--${name}`);
const readArg = name => {
  const index = args.indexOf(`--${name}`);
  if (index === -1) return undefined;
  const value = args[index + 1];
  if (value === undefined || value.startsWith('--')) {
    console.error(`[sign] --${name} needs a value`);
    process.exit(2);
  }
  return value;
};

const target = args.find((arg, index) => !arg.startsWith('--') && !(args[index - 1] ?? '').startsWith('--'));
if (!target) {
  console.error(
    'usage: node scripts/sign-windows.mjs <file.exe> [--thumbprint <hex> [--machine]] [--cert <file.pfx> [--cert-pass <pw>]]',
  );
  process.exit(2);
}
if (!existsSync(target)) {
  console.error(`[sign] file not found: ${target}`);
  process.exit(1);
}

/** Unsigned binaries are what the warning is about — say it loudly instead of claiming success. */
function unsigned(reason) {
  console.error(`[sign] UNSIGNED — ${reason}`);
  console.error('[sign] Users will see "Unbekannter Herausgeber" (SmartScreen/UAC).');
  console.error('[sign] Either put the certificate in a store and pass --thumbprint <hex> (no password,');
  console.error('[sign] no key file), or hand over a file: --cert <pfx> / $env:SIGNING_CERT_PATH.');
  process.exit(1);
}

// ── The key material ───────────────────────────────────────────────────────────────────────────
let tempCert = null;

/** The PFX is a private key on disk; it must not survive this process, however it ends. */
function removeTempCert() {
  if (!tempCert) return;
  try {
    rmSync(tempCert, { force: true });
  } catch {
    /* best effort — the file sits in the user temp directory */
  }
  tempCert = null;
}
process.on('exit', removeTempCert);
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => {
    removeTempCert();
    process.exit(130);
  });
}

function resolveCertificate() {
  const explicit = readArg('cert');
  if (explicit) {
    if (!existsSync(explicit)) unsigned(`certificate not found: ${explicit}`);
    return resolve(explicit);
  }
  const fromEnv = process.env.SIGNING_CERT_PATH;
  if (fromEnv) {
    if (!existsSync(fromEnv)) unsigned('SIGNING_CERT_PATH points at nothing');
    return resolve(fromEnv);
  }
  const base64 = process.env.SIGNING_CERT;
  if (base64) {
    tempCert = join(tmpdir(), `0o-codesign-${process.pid}-${Date.now()}.pfx`);
    // `mode` is honoured on POSIX; on Windows the temp directory is already per user.
    writeFileSync(tempCert, Buffer.from(base64, 'base64'), { mode: 0o600 });
    return tempCert;
  }
  return null;
}

function resolvePassword(certPath) {
  const explicit = readArg('cert-pass');
  if (explicit) return explicit;
  if (process.env.SIGNING_CERT_PASSWORD) return process.env.SIGNING_CERT_PASSWORD;
  const sidecar = join(dirname(certPath), 'WINDOWS_CERT_PASSWORD');
  if (existsSync(sidecar)) return readFileSync(sidecar, 'utf8').trim();
  return null;
}

const signTool = findSignTool();
if (!signTool) {
  console.error('[sign] signtool.exe not found — install the Windows SDK (or put signtool on the PATH)');
  process.exit(1);
}

const thumbprint = readArg('thumbprint') ?? process.env.SIGNING_CERT_THUMBPRINT;
const machineStore = has('machine') || process.env.SIGNING_CERT_MACHINE === '1';
const timestampUrl = 'http://timestamp.digicert.com';

// Only look for a key file when the store route is not taken — otherwise `SIGNING_CERT` would be
// unpacked to the temp directory for nothing (a private key on disk that nobody needs).
const certificate = thumbprint ? null : resolveCertificate();
if (!certificate && !thumbprint) unsigned('no certificate configured and no --thumbprint given');

const password = certificate && !thumbprint ? resolvePassword(certificate) : null;
if (certificate && !thumbprint && !password) {
  // An unprotected export is legal; an interactive prompt is not (unattended builds would hang).
  console.warn('[sign] no password set (SIGNING_CERT_PASSWORD / --cert-pass) — trying an unprotected key');
}

try {
  let signArgs;

  if (thumbprint) {
    // Route 1: the key stays in the store. No password, no key file, nothing to leak.
    const hex = thumbprint.replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
    if (hex.length < 40) unsigned(`the thumbprint looks truncated (${hex.length} hex characters)`);
    console.log(`[sign] ${target}`);
    console.log(`[sign] certificate store${machineStore ? ' (machine)' : ' (user)'} · ${hex}`);
    signArgs = ['sign', '/fd', 'SHA256', '/tr', timestampUrl, '/td', 'SHA256', '/sha1', hex];
    if (machineStore) signArgs.push('/sm');
    signArgs.push(target);
  } else {
    console.log(`[sign] ${target}`);
    console.log(`[sign] certificate ${tempCert ? '(unpacked from $env:SIGNING_CERT)' : certificate}`);
    console.warn('[sign] note: signtool takes this password as a command-line argument — prefer --thumbprint');
    signArgs = ['sign', '/fd', 'SHA256', '/tr', timestampUrl, '/td', 'SHA256', '/f', certificate];
    if (password) signArgs.push('/p', password);
    signArgs.push(target);
  }

  // Arguments as an array: nothing is re-split by a shell.
  execFileSync(signTool, signArgs, { stdio: 'inherit' });
  execFileSync(signTool, ['verify', '/pa', '/v', target], { stdio: 'inherit' });
  console.log('[sign] signed and verified');
} catch (error) {
  console.error(`[sign] failed (exit ${error.status ?? 'unknown'})`);
  process.exit(typeof error.status === 'number' ? error.status : 1);
} finally {
  removeTempCert();
}
