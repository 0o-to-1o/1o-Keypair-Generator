// Global foundation first: component styles must be able to override it, and CSS is injected in
// module-evaluation order.
import './styles/base.scss';

import Aurelia, { Registration } from 'aurelia';
import { I18nConfiguration } from '@aurelia/i18n';
import { App } from './app.ts';
import { loadLocalization } from './i18n/resources.ts';
import { applyHtmlLang, resolveInitialLanguage } from './i18n/locales.ts';
import { ThemeService } from './services/theme-service.ts';

// Theme and language are applied **before** the app starts: the theme is nothing but a class on
// `<body>`, and the first paint should not flash the wrong palette or language.
const themeService = new ThemeService();
themeService.init();

// The language may need one round trip into the shell — the installer's choice outranks the
// WebView's, which only knows Windows. Starting after it resolves costs a few milliseconds and
// prevents a first paint in the wrong language.
void start();

async function start(): Promise<void> {
  const language = await resolveInitialLanguage();
  const initialTranslations = await loadLocalization(language);
  const englishTranslations = language === 'en' ? initialTranslations : await loadLocalization('en');
  if (!initialTranslations || !englishTranslations) {
    throw new Error(`Could not load startup translations for "${language}".`);
  }

  const resources = {
    en: { translation: englishTranslations },
    [language]: { translation: initialTranslations },
  };
  applyHtmlLang(language);

  await Aurelia.register(
    I18nConfiguration.customize(options => {
      // `i18n="key"` sets text, `i18n="[title]key"` sets an attribute — the same syntax 0o uses.
      options.translationAttributeAliases = ['i18n', 'tr'];
      options.initOptions = {
        lng: language,
        fallbackLng: 'en',
        resources,
      };
    }),
    Registration.instance(ThemeService, themeService),
  )
    .app(App)
    .start();
}
