import { I18N } from '@aurelia/i18n';
import { resolve } from 'aurelia';
import { DropsideMenu } from '../dropside/dropside-menu.ts';
import {
  applyHtmlLang,
  getStoredLanguage,
  localeById,
  LOCALES,
  storeLanguage,
  type AppLocale,
} from '../../i18n/locales.ts';
import { ensureLocaleLoaded } from '../../i18n/resources.ts';
import './languages.scss';

/**
 * Language picker of the toolbar — the 0o flag list.
 *
 * Deviates from 0o in one point: hovering does **not** switch the language (their component
 * previews it, which repaints the whole app while the pointer crosses the list). A click commits.
 * The `kg:locale-changed` event is the signal every component listens to when it has to recompute
 * text it produced in TypeScript (an `i18n` attribute updates by itself).
 */
export class Languages extends DropsideMenu {
  public static bindables = ['menu'] as const;

  /** Row variant: icon + label + the current language, for the flipper's vertical menu. */
  public menu = false;

  private readonly i18n: I18N = resolve(I18N);

  public readonly locales = LOCALES;
  public current: string = getStoredLanguage();

  /** The picker's current language, for the label of the row. */
  public get currentName(): string {
    return localeById(this.current).name;
  }

  public itemClass(locale: AppLocale): string {
    return locale.id === this.current ? 'dropside-item languages__item is-active' : 'dropside-item languages__item';
  }

  public select(locale: AppLocale): void {
    this.closeMenu();
    void this.commitLocale(locale);
  }

  private async commitLocale(locale: AppLocale): Promise<void> {
    try {
      await ensureLocaleLoaded(this.i18n, locale.id);
      await this.i18n.setLocale(locale.id);
    } catch (error) {
      console.error(`[i18n] Could not load locale "${locale.id}".`, error);
      return;
    }

    this.current = locale.id;
    storeLanguage(locale.id);
    applyHtmlLang(locale.id);
    window.dispatchEvent(new CustomEvent('kg:locale-changed', { detail: locale.id }));
  }
}
