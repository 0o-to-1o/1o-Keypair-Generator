// Global foundation first: component styles must be able to override it, and CSS is injected in
// module-evaluation order.
import './styles/base.scss';

import Aurelia, { Registration } from 'aurelia';
import { I18nConfiguration } from '@aurelia/i18n';
import { App } from './app.ts';
import { loadLocalization } from './i18n/resources.ts';
import { applyHtmlLang, resolveInitialLanguage } from './i18n/locales.ts';
import { ThemeService } from './services/theme-service.ts';
import { DesignSystemService } from './services/design-system-service.ts';
import { installScrollbarAutoHide } from './services/scrollbar-autohide.ts';

installScrollbarAutoHide();

// Theme and language are applied **before** the app starts: the theme is nothing but a class on
// `<body>`, and the first paint should not flash the wrong palette or language.
const themeService = new ThemeService();
themeService.init();

// Dasselbe für die Zeichenart (Classic/Modern): sie ist eine Klasse an `<html>` und ebenso
// billig — aber ebenso sichtbar, wenn sie erst nach dem ersten Bild käme.
const designSystemService = new DesignSystemService();
designSystemService.init();

// The language may need one round trip into the shell — the installer's choice outranks the
// WebView's, which only knows Windows. Starting after it resolves costs a few milliseconds and
// prevents a first paint in the wrong language.
//
// `finally`: der Splash aus `index.html` verschwindet auch dann, wenn der Start wirft — sonst
// starrt der Nutzer auf ein Zeichen über einem leeren Fenster und weiß nicht, ob noch etwas kommt.
void start()
  .catch(error => {
    console.error('[boot] the app did not start:', error);
  })
  .finally(hideBootOverlay);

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
    Registration.instance(DesignSystemService, designSystemService),
  )
    .app(App)
    .start();
}

/**
 * The splash from `index.html` goes away once the app is up — and it goes away **whatever**
 * happened: a start that throws would otherwise leave the user staring at a glyph over a blank
 * window with no way to know whether something is still coming.
 */
function hideBootOverlay(): void {
  const overlay = document.getElementById('boot-overlay');
  if (!overlay) {
    return;
  }
  overlay.classList.add('is-hidden');
  window.setTimeout(() => overlay.remove(), 600);
}
