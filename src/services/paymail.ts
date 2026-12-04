/**
 * The two paymail endpoints this app needs — nothing more.
 *
 * The same order as `0o-frontend/src/services/paymailClient.ts`:
 *
 * 1. `https://<domain>/.well-known/bsvalias` names the templates.
 * 2. `pki` returns `{ pubkey }` — the counterparty's identity key.
 * 3. `public-profile` (`f12f968c92d6`, otherwise `public-profile`) returns the display name.
 *
 * Paymail hosts send no CORS header. In the dev server the fetch therefore goes through
 * `/paymail-proxy` (`vite.config.ts`); the built page queries directly and then fails,
 * and the key has to be entered by hand. The desktop app does not query at all — it has no network.
 */

/** `pki` — the identity key the BRC-42 card uses as the counterparty. */
export const PKI = 'pki';
/** `public-profile` — the display name, first under its BRFC code. */
export const PUBLIC_PROFILE = ['f12f968c92d6', 'public-profile'];

export interface PaymailIdentity {
  /** Compressed key, 33 bytes hex (`02`/`03` + 64 characters). */
  pubkey: string;
  /** Display name from `public-profile`, empty when the host names none. */
  name: string;
}

/**
 * Some providers do not answer `/.well-known/bsvalias` on the address's domain.
 * The same mapping as `getMappedDomain` in `TypescriptSV`: only the host changes, the alias stays.
 */
const DISCOVERY_HOST: Record<string, string> = { 'handcash.io': 'cloud.handcash.io' };

/** The host that actually serves the capabilities. */
export function discoveryHost(domain: string): string {
  return DISCOVERY_HOST[domain.trim().toLowerCase()] ?? domain;
}

/** `alias@domain` roughly — the same rule as `isPaymail`, without any DNS claim. */
export function looksLikePaymail(value: string): boolean {
  const trimmed = value.trim();
  const at = trimmed.indexOf('@');
  return at > 0 && trimmed.indexOf('.', at) > at + 1 && !trimmed.includes(' ');
}

/** Through the proxy in the dev server, directly otherwise. */
function throughProxy(target: string): string {
  return import.meta.env.DEV ? `/paymail-proxy?url=${encodeURIComponent(target)}` : target;
}

/** Replace `{alias}` and `{domain.tld}` in the template — the two tokens these endpoints use. */
function fill(template: string, alias: string, domain: string): string {
  return template
    .replaceAll('{alias}', encodeURIComponent(alias))
    .replaceAll('{domain.tld}', encodeURIComponent(domain));
}

async function getJson(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(throughProxy(url), { headers: { Accept: 'application/json' } });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return (await response.json()) as Record<string, unknown>;
}

/** The domain's capabilities — the templates for `pki` and `public-profile`. */
async function capabilities(domain: string): Promise<Record<string, unknown>> {
  const body = await getJson(`https://${discoveryHost(domain)}/.well-known/bsvalias`);
  return (body.capabilities as Record<string, unknown>) ?? {};
}

/** `pki` → the compressed public key. */
async function publicKey(alias: string, domain: string, caps: Record<string, unknown>): Promise<string> {
  const template = caps[PKI];
  if (typeof template !== 'string') throw new Error('pki');
  const body = await getJson(fill(template, alias, domain));
  const key = typeof body.pubkey === 'string' ? body.pubkey.trim() : '';
  if (!/^(02|03)[0-9a-fA-F]{64}$/.test(key)) throw new Error('pubkey');
  return key;
}

/** `public-profile` → the display name, empty when the host does not carry one. */
async function displayName(alias: string, domain: string, caps: Record<string, unknown>): Promise<string> {
  const code = PUBLIC_PROFILE.find(candidate => typeof caps[candidate] === 'string');
  if (!code) return '';
  try {
    const body = await getJson(fill(caps[code] as string, alias, domain));
    return typeof body.name === 'string' ? body.name.trim() : '';
  } catch {
    return '';
  }
}

/** Key and, where present, the name — the two endpoints behind one call. */
export async function resolvePaymail(paymail: string): Promise<PaymailIdentity> {
  const [alias, domain] = paymail.trim().split('@');
  const caps = await capabilities(domain);
  return { pubkey: await publicKey(alias, domain, caps), name: await displayName(alias, domain, caps) };
}
