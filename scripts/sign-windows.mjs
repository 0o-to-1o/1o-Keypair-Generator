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
 * Certificate lookup, first hit wins (same conventions as 1o Studio, so one environment serves both):
 *   1. `--cert <file.pfx>`
 *   2. `$env:SIGNING_CERT_PATH`
 *   3. `$env:SIGNING_CERT` — the `.pfx` as Base64 (CI variable; unpacked into a temp file)
 *   4. `<repo>/tmp-secret/WINDOWS_CERT.pfx` — this project's own host secret (gitignored)
 *   5. `<repo>/../0o/tmp-secret/WINDOWS_CERT.pfx` — the monorepo's shared host secret
 *
 * Password: `--cert-pass <pw>`, else `$env:SIGNING_CERT_PASSWORD`, else a `WINDOWS_CERT_PASSWORD`
 * file next to the certificate. Never asked interactively — an unattended build would hang.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { findSignTool } from './lib/signtool.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);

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

const target = args.filter(arg => !arg.startsWith('--'))[0];
if (!target) {
  console.error('usage: node scripts/sign-windows.mjs <file.exe> [--cert <file.pfx>] [--cert-pass <pw>]');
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
  console.error('[sign] Provide a certificate: --cert <pfx>, $env:SIGNING_CERT_PATH, $env:SIGNING_CERT (base64),');
  console.error('[sign] or place tmp-secret/WINDOWS_CERT.pfx in this repo.');
  process.exit(1);
}

let tempCert = null;
function resolveCertificate() {
  const explicit = readArg('cert');
  if (explicit) {
    if (!existsSync(explicit)) unsigned(`certificate not found: ${explicit}`);
    return resolve(explicit);
  }
  const fromEnv = process.env.SIGNING_CERT_PATH;
  if (fromEnv) {
    if (!existsSync(fromEnv)) unsigned(`SIGNING_CERT_PATH points at nothing: ${fromEnv}`);
    return resolve(fromEnv);
  }
  const base64 = process.env.SIGNING_CERT;
  if (base64) {
    tempCert = join(tmpdir(), `0o-codesign-${process.pid}-${Date.now()}.pfx`);
    writeFileSync(tempCert, Buffer.from(base64, 'base64'));
    return tempCert;
  }
  for (const candidate of [
    join(root, 'tmp-secret', 'WINDOWS_CERT.pfx'),
    join(root, '..', '0o', 'tmp-secret', 'WINDOWS_CERT.pfx'),
  ]) {
    if (existsSync(candidate)) return resolve(candidate);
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

const certificate = resolveCertificate();
if (!certificate) unsigned('no code-signing certificate configured');
const password = resolvePassword(certificate);
if (!password) {
  // An unprotected export is legal; an interactive prompt is not (unattended builds would hang).
  console.warn('[sign] no password set (SIGNING_CERT_PASSWORD / --cert-pass) — trying an unprotected key');
}

const timestampUrl = 'http://timestamp.digicert.com';

try {
  console.log(`[sign] ${target}`);
  console.log(`[sign] certificate ${tempCert ? '(unpacked from $env:SIGNING_CERT)' : certificate}`);

  // Arguments as an array: `/f` and `/p` must never be re-split by a shell.
  const signArgs = ['sign', '/fd', 'SHA256', '/tr', timestampUrl, '/td', 'SHA256', '/f', certificate];
  if (password) signArgs.push('/p', password);
  signArgs.push(target);
  execFileSync(signTool, signArgs, { stdio: 'inherit' });

  execFileSync(signTool, ['verify', '/pa', '/v', target], { stdio: 'inherit' });
  console.log('[sign] signed and verified');
} catch (error) {
  console.error(`[sign] failed (exit ${error.status ?? 'unknown'})`);
  process.exit(typeof error.status === 'number' ? error.status : 1);
} finally {
  if (tempCert) rmSync(tempCert, { force: true });
}
