import { api, type BrandTarget } from '../../services/keypair-api.ts';
import './brand-flipper.scss';

/**
 * Modified 0o brand flipper: the trigger button wears the app's 𝔹 mark, and shows a lens while it
 * is hovered, focused or open — so it reads as a control exactly when it is used, and as this app
 * the rest of the time.
 *
 * The mark itself is *not* the trigger, so the brand marks in the row keep their job as links. The
 * lens turns 70° clockwise while the row is open and back when it closes (`aria-expanded` drives
 * the transform, 260 ms) — that turn is why it stays visible while the row is open. Both glyphs sit
 * in one grid cell, so swapping them never moves the button.
 *
 * Not carried over: logout (no account) and the notification bell (no server). The two brand marks
 * in the row **are** links — 0o opens the website, 1o opens the desktop app through its
 * `bitcoin://` handler — but they leave the app through the operating system, never through the
 * WebView: a navigation inside the shell would replace the generator with a web page.
 *
 * `compact` is for the title bar: the mark shrinks and the row is laid out inline to its right, so
 * a 2.5rem window bar does not have to grow to fit the tools.
 */
export class BrandFlipper {
  public static bindables = ['revealed', 'onToggleReveal', 'compact', 'page', 'network', 'onNetworkChange'] as const;

  public revealed = false;
  public onToggleReveal: (() => void) | null = null;
  public compact = false;
  /** Which page is shown — 𝔹 and 𝔻 mark it, and the marks say where the click leads. */
  public page: 'generator' | 'docs' = 'generator';
  /**
   * The network the open page computes for. `null` is the honest default: the documentation page
   * does not depend on a network, so the row does not appear there at all.
   */
  public network: 'mainnet' | 'testnet' | null = null;
  public onNetworkChange: ((network: 'mainnet' | 'testnet') => void) | null = null;

  public flipped = false;
  /** The `<section>` of this component — assigned by `ref`, like the dropside's `root`. */
  public root: HTMLElement | null = null;

  public attached(): void {
    document.addEventListener('pointerdown', this.onDocumentPointerDown, true);
    document.addEventListener('keydown', this.onDocumentKeyDown);
  }

  public detaching(): void {
    document.removeEventListener('pointerdown', this.onDocumentPointerDown, true);
    document.removeEventListener('keydown', this.onDocumentKeyDown);
  }

  /**
   * A menu that closes only on its own trigger is a trap: one click anywhere else puts it away.
   * Capture phase, exactly like `DropsideMenu` — the pointer sequence still reaches the page
   * underneath, so the click that closes the menu also does its job.
   */
  private readonly onDocumentPointerDown = (event: PointerEvent): void => {
    if (!this.flipped) {
      return;
    }
    const target = event.target as Node | null;
    if (!target || !this.root || this.root.contains(target)) {
      return;
    }
    this.flipped = false;
  };

  private readonly onDocumentKeyDown = (event: KeyboardEvent): void => {
    if (event.key === 'Escape' && this.flipped) {
      this.flipped = false;
    }
  };

  public get hostClass(): string {
    return this.compact ? 'brand-flipper brand-flipper--compact' : 'brand-flipper';
  }

  public toggle(): void {
    this.flipped = !this.flipped;
  }

  /** 𝔹 — back to the generator (this app's own page). */
  public openGenerator(): void {
    this.navigate('generator');
  }

  /**
   * 𝔻 opens the documentation page — a page of this app, not an external target, so it never goes
   * through the OS. The shell owns which page is shown: a window event, the same pattern as
   * `kg:link-failed` and `kg:locale-changed`, keeps the component free of that state.
   */
  public openDocs(): void {
    this.navigate('docs');
  }

  private navigate(page: 'generator' | 'docs'): void {
    this.flipped = false;
    window.dispatchEvent(new CustomEvent('kg:navigate', { detail: page }));
  }

  /**
   * The network is the page's state, not the menu's: the flipper only offers the choice and hands
   * it back, so there is one owner of what the app is currently computing for.
   */
  public chooseNetwork(network: 'mainnet' | 'testnet'): void {
    if (network === this.network) {
      return;
    }

    this.onNetworkChange?.(network);
  }

  public openTarget(target: BrandTarget, event: MouseEvent): void {
    // The `href` stays for a browser without IPC; inside the shell the OS handler takes over.
    event.preventDefault();
    void api.openBrandTarget(target).catch(() => {
      // A plain window event, like `kg:locale-changed`: a custom DOM event dispatched from a
      // promise callback does not reach an Aurelia `.trigger` listener reliably.
      window.dispatchEvent(new CustomEvent('kg:link-failed', { detail: target }));
    });
  }
}
