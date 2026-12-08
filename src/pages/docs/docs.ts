import { bindable } from 'aurelia';
import { docsFor, type DocBundle, type DocStep } from './data/documentation.ts';
import { getStoredLanguage } from '../../i18n/locales.ts';
import type { PageModel } from '../page-model.ts';
import './docs.scss';

/**
 * The documentation page: every step of the app written out — randomness, the word list, paths,
 * ECDH, the backup.
 *
 * The prose comes from `src/pages/docs/data/documentation.ts` (content, one bundle per language), never from
 * the locale files: a page of text is written and reviewed like an article, not like a label.
 * Navigation is a plain window event (`kg:navigate`), the same pattern the app already uses for
 * `kg:link-failed` and `kg:locale-changed` — no router for two pages.
 */
export class Docs {
  @bindable public revealed = true;
  @bindable public onToggleReveal: () => void = () => {
    /* the shell replaces this */
  };
  /** Set by the shell: `true` inside the Tauri window (desktop or Android). */
  @bindable public isTauri = false;

  public activate(model: PageModel): void {
    this.revealed = model.revealed;
    this.onToggleReveal = model.onToggleReveal;
    this.isTauri = model.isTauri;
  }

  public readonly isAndroid = typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);
  /** The desktop shell draws its own title bar, so the flipper is not repeated in the page. */
  public get isDesktopShell(): boolean {
    return this.isTauri && !this.isAndroid;
  }

  /** Mirrors the i18n locale; `kg:locale-changed` keeps it in step with the picker. */
  public locale: string = getStoredLanguage();

  public get bundle(): DocBundle {
    return docsFor(this.locale);
  }

  /** Reading `bundle` (and with it `locale`) is what makes Aurelia re-render on a switch. */
  public get steps(): readonly DocStep[] {
    return this.bundle.steps;
  }

  /**
   * A paragraph split on backticks, so identifiers (`m/0'/3'`, `crypto.getRandomValues`) can render
   * monospace. Splitting beats injecting HTML: the text stays text.
   */
  public docParts(text: string): { value: string; code: boolean }[] {
    return text
      .split('`')
      .map((value, index) => ({ value, code: index % 2 === 1 }))
      .filter(part => part.value.length > 0);
  }

  public attached(): void {
    window.addEventListener('kg:locale-changed', this.onLocaleChanged);
  }

  public detaching(): void {
    window.removeEventListener('kg:locale-changed', this.onLocaleChanged);
  }

  public onLocaleChanged = (event: Event): void => {
    const detail = (event as CustomEvent<string>).detail;
    this.locale = typeof detail === 'string' && detail ? detail : getStoredLanguage();
  };

  /** Back to the generator — the shell owns which page is shown. */
  public back(): void {
    window.dispatchEvent(new CustomEvent('kg:navigate', { detail: 'generator' }));
  }
}
