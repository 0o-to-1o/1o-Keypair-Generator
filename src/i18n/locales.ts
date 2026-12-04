// Locale registry — the single place that knows which languages exist, what they are called,
// where their flag lives and how their tag maps onto `Intl`.
//
// Translation bundles live with their owning modules. `resources.ts` discovers and merges them
// into the resource bundle i18next expects.

import { api } from '../services/keypair-api.ts';

export interface AppLocale {
  readonly id: string;
  /** Native name — never translated. */
  readonly name: string;
  readonly flag: string;
  /** Value for `<html lang>`. */
  readonly htmlLang: string;
  /** BCP-47 tag for `Intl`. Never the app's language id: `american_revolutioneers`
   *  is not a valid tag and `Intl.NumberFormat` throws a RangeError on it. */
  readonly intlTag: string;
}

export const LOCALES: readonly AppLocale[] = [
  { id: 'en', name: 'English', flag: '/svg/flags/uk.svg', htmlLang: 'en', intlTag: 'en-GB' },
  { id: 'de', name: 'Deutsch', flag: '/svg/flags/germany.svg', htmlLang: 'de', intlTag: 'de-DE' },
  { id: 'fr', name: 'Français', flag: '/svg/flags/france.svg', htmlLang: 'fr', intlTag: 'fr-FR' },
  { id: 'es', name: 'Español', flag: '/svg/flags/spain.svg', htmlLang: 'es', intlTag: 'es-ES' },
  {
    id: 'american_revolutioneers',
    name: 'American Revolutioneers',
    flag: '/svg/flags/betsy_ross_new.svg',
    htmlLang: 'en',
    intlTag: 'en-US',
  },
];

export const DEFAULT_LOCALE = 'en';
export const LANGUAGE_STORAGE_KEY = 'kg:language';

export const localeById = (id: string): AppLocale => LOCALES.find(locale => locale.id === id) ?? LOCALES[0];

export const isKnownLocale = (id: unknown): id is string =>
  typeof id === 'string' && LOCALES.some(locale => locale.id === id);

/** The choice made in the app itself, or `null` when the user never picked one. */
export function storedLanguage(): string | null {
  try {
    const stored = localStorage.getItem(LANGUAGE_STORAGE_KEY);
    if (isKnownLocale(stored)) {
      return stored;
    }
  } catch {
    // Storage blocked — no stored choice.
  }
  return null;
}

/** What the WebView reports; on Windows that is the display language of the system. */
function preferredLanguage(): string | null {
  const candidates = typeof navigator === 'undefined' ? [] : [navigator.language, ...navigator.languages];
  for (const candidate of candidates) {
    const base = (candidate ?? '').toLowerCase().split('-')[0];
    if (isKnownLocale(base)) {
      return base;
    }
  }
  return null;
}

/** Stored choice, then the browser's preference, then English. */
export function getStoredLanguage(): string {
  return storedLanguage() ?? preferredLanguage() ?? DEFAULT_LOCALE;
}

/**
 * The language the app **opens** with: a choice made in the app first, then the one made in the
 * Windows installer, then the WebView's preference.
 *
 * The installer has to come before the WebView: WebView2 follows the Windows display language, so an
 * English install on a German machine would open in German although the wizard asked — and the one
 * thing a language selector must not do is get ignored.
 */
export async function resolveInitialLanguage(): Promise<string> {
  const stored = storedLanguage();
  if (stored) {
    return stored;
  }
  const installed = await installerLanguage();
  return installed ?? preferredLanguage() ?? DEFAULT_LOCALE;
}

/** The installer's answer, read from the shell. Never fatal: an old build has no such command. */
async function installerLanguage(): Promise<string | null> {
  try {
    const installed = await api.installedLanguage();
    return isKnownLocale(installed) ? installed : null;
  } catch {
    return null;
  }
}

export function storeLanguage(id: string): void {
  try {
    localStorage.setItem(LANGUAGE_STORAGE_KEY, id);
  } catch {
    // Not fatal: the switch still applies for this session.
  }
}

export function applyHtmlLang(id: string): void {
  document.documentElement.lang = localeById(id).htmlLang;
}

/**
 * Locale-aware number formatting that can never throw. An invalid tag in a template binding
 * takes the whole page down, so the fallback is the plain number, not an exception.
 */
export function formatNumber(value: number, id: string): string {
  try {
    return new Intl.NumberFormat(localeById(id).intlTag).format(value);
  } catch {
    return String(value);
  }
}
