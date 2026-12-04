import { isShellAvailable } from './services/keypair-api.ts';
import './app.scss';

type Page = 'generator' | 'docs';

/**
 * The shell. It knows whether a frameless window needs our own title bar, remembers whether that
 * bar is revealed, and decides **which page is shown**.
 *
 * Two pages, no router: the generator (`src/pages/generator`) and the documentation
 * (`src/pages/docs`). Navigation is one window event (`kg:navigate`) — the same pattern the app
 * already uses for `kg:link-failed` and `kg:locale-changed`. A router would buy history handling
 * nobody asked for, and swapping two components is cheap.
 */
export class App {
  public readonly shellAvailable = isShellAvailable();
  public readonly isAndroid = typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);
  /** Only the desktop shell is frameless and gets our own title bar. */
  public readonly isDesktopShell = this.shellAvailable && !this.isAndroid;

  public revealed = true;
  public page: Page = 'generator';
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
    // A page switch starts at the top, or the reader lands in the middle of the other page.
    document.querySelector('.app')?.scrollTo({ top: 0 });
    window.scrollTo({ top: 0 });
  };
}
