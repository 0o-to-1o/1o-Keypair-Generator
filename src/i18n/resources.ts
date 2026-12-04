import type { I18N } from '@aurelia/i18n';

type TranslationTree = { [key: string]: string | TranslationTree };

const moduleTranslationFiles: Record<string, () => Promise<unknown>> = import.meta.glob('../**/translations/*.json');
const moduleLocalePattern = /\/translations\/([A-Za-z0-9_-]+)\.json$/;

function isTree(value: unknown): value is TranslationTree {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function unwrap(module: unknown): TranslationTree {
  const record = isTree(module) ? module : null;
  const value = record && 'default' in record ? record.default : module;
  return isTree(value) ? value : {};
}

function merge(base: TranslationTree, extra: TranslationTree): TranslationTree {
  const result: TranslationTree = { ...base };
  for (const [key, value] of Object.entries(extra)) {
    const current = result[key];
    result[key] = isTree(current) && isTree(value) ? merge(current, value) : value;
  }
  return result;
}

async function loadModuleTranslations(locale: string): Promise<TranslationTree> {
  const entries = Object.entries(moduleTranslationFiles).filter(
    ([path]) => moduleLocalePattern.exec(path)?.[1]?.toLowerCase() === locale,
  );
  const modules = await Promise.all(entries.map(([, load]) => load()));
  return modules.map(unwrap).reduce(merge, {});
}

export async function loadLocalization(locale: string): Promise<TranslationTree | null> {
  const code = locale.trim().toLowerCase();
  const moduleTranslations = await loadModuleTranslations(code);
  return Object.keys(moduleTranslations).length ? moduleTranslations : null;
}

export async function ensureLocaleLoaded(i18n: I18N, locale: string): Promise<void> {
  const code = locale.trim().toLowerCase();
  if (!code || i18n.i18next.hasResourceBundle(code, 'translation')) {
    return;
  }

  const translations = await loadLocalization(code);
  if (!translations) {
    throw new Error(`No translations are available for locale "${code}".`);
  }

  i18n.i18next.addResourceBundle(code, 'translation', translations, true, true);
}
