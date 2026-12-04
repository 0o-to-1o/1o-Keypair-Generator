/**
 * Shared behaviour for the two drop-downs in the toolbar (theme + language).
 *
 * Both are the 0o `.dropside` pattern: a trigger, a panel that opens on hover (short delay) and
 * on click, closes on mouse-leave (with a grace period so the pointer can cross the gap), on a
 * click outside and on Escape.
 *
 * The host element arrives as `<HTMLElement>` through `ref` from the template — **not** via
 * `resolve(INode)` or a constructor parameter: 0o lost an afternoon to
 * `constructor(element?: Element)` being `undefined` at runtime with TC39 decorators (no
 * `design:paramtypes`), which made every outside-click handler a silent no-op.
 */
export abstract class DropsideMenu {
  /** The `.dropside` wrapper — assigned by `ref` in the template. */
  public root: HTMLElement | null = null;

  public isOpen = false;

  private openTimer: number | undefined;
  private closeTimer: number | undefined;

  private readonly onPointerDown = (event: PointerEvent): void => {
    const target = event.target as Node | null;
    if (!target || !this.root || this.root.contains(target)) {
      return;
    }
    this.closeMenu();
  };

  private readonly onKeyDown = (event: KeyboardEvent): void => {
    if (event.key === 'Escape' && this.isOpen) {
      this.closeMenu();
    }
  };

  protected openDelayMs = 300;
  protected closeDelayMs = 350;

  public attached(): void {
    document.addEventListener('pointerdown', this.onPointerDown, true);
    document.addEventListener('keydown', this.onKeyDown);
  }

  public detaching(): void {
    document.removeEventListener('pointerdown', this.onPointerDown, true);
    document.removeEventListener('keydown', this.onKeyDown);
    this.cancelTimers();
  }

  public toggle(): void {
    if (this.isOpen) {
      this.closeMenu();
    } else {
      this.openMenu();
    }
  }

  public openMenu(): void {
    this.cancelTimers();
    if (this.isOpen) {
      return;
    }
    this.isOpen = true;
    this.onOpened();
  }

  public closeMenu(): void {
    this.cancelTimers();
    if (!this.isOpen) {
      return;
    }
    this.isOpen = false;
    this.onClosed();
  }

  public onHoverEnter(): void {
    this.cancelTimers();
    this.openTimer = window.setTimeout(() => this.openMenu(), this.openDelayMs);
  }

  public onHoverLeave(): void {
    this.cancelTimers();
    this.closeTimer = window.setTimeout(() => this.closeMenu(), this.closeDelayMs);
  }

  /** Called once the panel became visible. */
  protected onOpened(): void {
    // Nothing by default.
  }

  /** Called once the panel is gone — the place to undo a hover preview. */
  protected onClosed(): void {
    // Nothing by default.
  }

  private cancelTimers(): void {
    if (this.openTimer !== undefined) {
      window.clearTimeout(this.openTimer);
      this.openTimer = undefined;
    }
    if (this.closeTimer !== undefined) {
      window.clearTimeout(this.closeTimer);
      this.closeTimer = undefined;
    }
  }
}
