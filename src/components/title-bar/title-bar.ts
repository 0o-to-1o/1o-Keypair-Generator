import { I18N } from '@aurelia/i18n';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { resolve } from 'aurelia';
import './title-bar.scss';

/**
 * The window's own title bar (the window is frameless: `decorations: false`).
 *
 * Modelled on `0o-frontend`'s title bar — brand on the left, window buttons on the right — but
 * without the omnibar and the badges. Only rendered inside the desktop shell: on Android the
 * system draws the chrome, and a plain browser has no window API at all.
 *
 * The brand flipper lives here (in `compact` mode) so the app body starts directly with the
 * page — `revealed` / `onToggleReveal` are passed through to it.
 *
 * Every button stops `mousedown`: the bar starts a *window drag* on mousedown, and without the
 * stop Windows takes the drag over and the click never arrives (AGENTS #32 in the 0o repo).
 */
export class TitleBar {
  public static bindables = ['revealed', 'onToggleReveal', 'page', 'network', 'onNetworkChange'] as const;

  private readonly i18n: I18N = resolve(I18N);

  public revealed = false;
  public onToggleReveal: (() => void) | null = null;
  /** Which page is shown — the flipper marks it. */
  public page: 'generator' | 'docs' = 'generator';
  /** The page's network, handed straight through to the flipper's last row. */
  public network: 'mainnet' | 'testnet' | null = null;
  public onNetworkChange: ((network: 'mainnet' | 'testnet') => void) | null = null;

  public isMaximized = false;
  /** "Maximize" / "Restore" — translated in TS, so it needs a nudge on a language switch. */
  public maximizeLabel = '';

  private readonly refreshLabel = (): void => {
    this.maximizeLabel = this.i18n.tr(this.isMaximized ? 'window.restore' : 'window.maximize');
  };

  private readonly onResize = (): void => {
    void this.refreshMaximized();
  };

  public async attached(): Promise<void> {
    this.refreshLabel();
    window.addEventListener('kg:locale-changed', this.refreshLabel);
    window.addEventListener('resize', this.onResize);
    await this.refreshMaximized();
  }

  public detaching(): void {
    window.removeEventListener('kg:locale-changed', this.refreshLabel);
    window.removeEventListener('resize', this.onResize);
  }

  public get maximizeIcon(): string {
    return this.isMaximized ? 'copy' : 'square';
  }

  public startDrag(event: MouseEvent): void {
    if (event.button !== 0) {
      return;
    }
    // A mousedown on a control belongs to the control, not to the drag.
    const target = event.target as HTMLElement | null;
    if (target?.closest('button, a, input, select, textarea')) {
      return;
    }
    void getCurrentWindow().startDragging();
  }

  /** Double-click on empty bar space maximises — not on a control. */
  public onDoubleClick(event: MouseEvent): void {
    const target = event.target as HTMLElement | null;
    if (target?.closest('button, a, input, select, textarea, .brand-flipper__row')) {
      return;
    }
    this.toggleMaximize();
  }

  public minimize(): void {
    void getCurrentWindow().minimize();
  }

  public toggleMaximize(): void {
    void getCurrentWindow()
      .toggleMaximize()
      .then(() => this.refreshMaximized())
      .catch(() => undefined);
  }

  public close(): void {
    void getCurrentWindow().close();
  }

  private async refreshMaximized(): Promise<void> {
    try {
      this.isMaximized = await getCurrentWindow().isMaximized();
    } catch {
      this.isMaximized = false;
    }
    this.refreshLabel();
  }
}
