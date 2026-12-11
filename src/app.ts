import { isShellAvailable, seedBackend } from './services/keypair-api.ts';
import './app.scss';
import type { PageModel } from './pages/page-model.ts';

type Page = 'generator' | 'docs';
type PageComponent =
  (typeof import('./pages/generator/generator.ts'))['Generator'] | (typeof import('./pages/docs/docs.ts'))['Docs'];

/**
 * The shell. It knows whether a frameless window needs our own title bar, remembers whether that
 * bar is revealed, and decides **which page is shown**.
 *
 * Two pages, no router: the generator (`src/pages/generator`) and the documentation
 * (`src/pages/docs`) are loaded on demand. Navigation is one window event (`kg:navigate`) — the
 * same pattern the app already uses for `kg:link-failed` and `kg:locale-changed`.
 */

/**
 * `kg:revealed` — one boolean, no key material. The eye is a preference like the theme, so it
 * survives a restart; a missing or unreadable value means "revealed", the historical default.
 */
const REVEAL_STORAGE_KEY = 'kg:revealed';

function readRevealed(): boolean {
  try {
    return localStorage.getItem(REVEAL_STORAGE_KEY) !== 'false';
  } catch {
    return true;
  }
}

function writeRevealed(revealed: boolean): void {
  try {
    localStorage.setItem(REVEAL_STORAGE_KEY, String(revealed));
  } catch {
    // A locked-down webview can refuse storage; the toggle then works for this session only.
  }
}

export class App {
  public readonly shellAvailable = isShellAvailable();
  public readonly isAndroid = typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);
  /** Only the desktop shell is frameless and gets our own title bar. */
  public readonly isDesktopShell = this.shellAvailable && !this.isAndroid;

  /**
   * Läuft dieser Build auf dem **Zeta**-Modul? Dann steht ein stilles Abzeichen in der Ecke
   * (`app.html`) — der Start-Toast war auf Dauer lästig (Vorgabe 2026-12-11). Die Erklärung, was
   * Zeta hier tut, hängt als `title` daran.
   */
  public readonly isZetaBackend = seedBackend() === 'zeta';

  public revealed = readRevealed();
  public page: Page = 'generator';
  public pageComponent: Promise<PageComponent> = this.loadPage(this.page);
  /**
   * The network the generator computes for. The generator owns it (it also changes it when a backup
   * is imported); the shell only mirrors it, because the desktop title bar shows the same choice and
   * has no access to the page's component.
   */
  public network: 'mainnet' | 'testnet' = 'mainnet';

  public attached(): void {
    window.addEventListener('kg:navigate', this.onNavigate);
    window.addEventListener('kg:network-state', this.onNetworkState);
    window.addEventListener('kg:capture-changed', this.onCaptureChanged);
  }

  public detaching(): void {
    window.removeEventListener('kg:navigate', this.onNavigate);
    window.removeEventListener('kg:network-state', this.onNetworkState);
    window.removeEventListener('kg:capture-changed', this.onCaptureChanged);
    if (this.toastTimer) {
      clearTimeout(this.toastTimer);
    }
  }

  public toggleReveal = (): void => {
    this.revealed = !this.revealed;
    writeRevealed(this.revealed);
    this.pageModel = { ...this.pageModel, revealed: this.revealed };
  };
  public pageModel: PageModel = {
    revealed: this.revealed,
    onToggleReveal: this.toggleReveal,
    isTauri: this.shellAvailable,
  };

  /**
   * The short confirmation for the screen-capture switch (`kg:capture-changed`). It lives here
   * rather than in the toolbar because the toolbar is rendered by the title bar on desktop and by a
   * page header elsewhere — the toast belongs to the window in both cases.
   */
  public toast = '';
  private toastTimer: ReturnType<typeof setTimeout> | null = null;

  public onCaptureChanged = (event: Event): void => {
    const message = (event as CustomEvent<string>).detail;
    if (!message) {
      return;
    }
    this.toast = message;
    if (this.toastTimer) {
      clearTimeout(this.toastTimer);
    }
    // Same two seconds as the generator's own message — long enough to read one sentence.
    this.toastTimer = setTimeout(() => {
      this.toast = '';
    }, 2000);
  };

  /** Mirrors what the generator reports, so the title bar shows the live value. */
  public onNetworkState = (event: Event): void => {
    const detail = (event as CustomEvent<string>).detail;
    if (detail === 'mainnet' || detail === 'testnet') {
      this.network = detail;
    }
  };

  /** From the title bar: the choice goes back to the generator, which applies and re-reports it. */
  public chooseNetwork = (network: 'mainnet' | 'testnet'): void => {
    if (network === this.network) {
      return;
    }
    this.network = network;
    window.dispatchEvent(new CustomEvent('kg:network-changed', { detail: network }));
  };

  /** `kg:navigate` carries the target page: `docs` or `generator`. */
  public onNavigate = (event: Event): void => {
    const detail = (event as CustomEvent<string>).detail;
    const next: Page = detail === 'docs' ? 'docs' : 'generator';
    if (next === this.page) {
      return;
    }
    this.page = next;
    this.pageComponent = this.loadPage(next);
    // A page switch starts at the top, or the reader lands in the middle of the other page.
    document.querySelector('.app')?.scrollTo({ top: 0 });
    window.scrollTo({ top: 0 });
  };

  private loadPage(page: Page): Promise<PageComponent> {
    return page === 'docs'
      ? import('./pages/docs/docs.ts').then(({ Docs }) => Docs)
      : import('./pages/generator/generator.ts').then(({ Generator }) => Generator);
  }
}
