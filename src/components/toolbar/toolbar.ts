import { I18N } from '@aurelia/i18n';
import { resolve } from 'aurelia';
import { api } from '../../services/keypair-api.ts';
import './toolbar.scss';

/**
 * The tool row of the brand flipper: theme | language | screen capture | reveal.
 *
 * Trimmed 0o toolbar — no settings link, no notification bell, no logout (this app has no account
 * and no navigation). The eye is the one addition that earns its place: it masks the secrets. The
 * video pair is its counterpart for the *window*: `video-off` while the screen-capture guard hides
 * the window from every recorder, `video` while it can be captured.
 *
 * The guard only exists in the desktop shell, so the button is not rendered elsewhere — the page
 * asks the API on attach and hides itself when the platform has no switch (browser, Android,
 * Linux/GTK). The choice is **stored** by the shell (`capture.json` next to the app data), so a
 * switch stays in force across restarts — the same preference 1o Studio keeps.
 */
export class Toolbar {
  public static bindables = ['revealed', 'onToggleReveal', 'menu'] as const;

  private readonly i18n: I18N = resolve(I18N);

  public readonly isDev = import.meta.env.DEV;
  public revealed = false;
  public onToggleReveal: (() => void) | null = null;
  /** Row variant of the tools — used inside the brand flipper's vertical menu. */
  public menu = false;
  /** Translated in TS, so they need a nudge when the language changes. */
  public revealLabel = '';
  public captureLabel = '';
  /** Row variant of the two switches: what it is, and what it is doing right now. */
  public revealText = '';
  public revealState = '';
  public captureText = '';
  public captureState = '';

  /** Answer of the shell: `false` on a browser tab, Android and Linux/GTK. */
  public captureSupported = false;
  /** `true` while the window is excluded from screen capture — the default everywhere it works. */
  public captureProtected = false;

  private readonly refreshLabel = (): void => {
    // Both rows read the same way: a **name** and its **state** ("Mask secrets · on",
    // "Screen recording · off"). The title adds the action, so the row itself never has to change
    // its wording when it is clicked — that was the confusing part when only one row did it.
    this.revealText = this.i18n.tr('toolbar.hide');
    this.revealState = this.i18n.tr(this.revealed ? 'toolbar.stateOff' : 'toolbar.stateOn');
    this.revealLabel = this.i18n.tr(this.revealed ? 'toolbar.unmasked' : 'toolbar.masked');

    this.captureLabel = this.i18n.tr(this.captureProtected ? 'toolbar.captureProtected' : 'toolbar.captureOpen');
    this.captureText = this.i18n.tr('toolbar.capture');
    // "Off" is the protected state, exactly like the `video-off` glyph.
    this.captureState = this.i18n.tr(this.captureProtected ? 'toolbar.stateOff' : 'toolbar.stateOn');
  };

  public attached(): void {
    this.refreshLabel();
    window.addEventListener('kg:locale-changed', this.refreshLabel);
    void this.loadCaptureState();
  }

  public detaching(): void {
    window.removeEventListener('kg:locale-changed', this.refreshLabel);
  }

  public revealedChanged(): void {
    this.refreshLabel();
  }

  /** The icon shows the **state**, like the video pair: `eye-off` while the secrets are masked. */
  public get revealIcon(): string {
    return this.revealed ? 'eye' : 'eye-off';
  }

  /** The icon shows the **state**: no `video` while the window is hidden from capture. */
  public get captureIcon(): string {
    return this.captureProtected ? 'video-off' : 'video';
  }

  public toggleReveal(): void {
    this.onToggleReveal?.();
  }

  /** Switches the guard; the shell shows the confirmation (`kg:capture-changed`) as a short toast. */
  public async toggleCapture(): Promise<void> {
    if (!this.captureSupported) {
      return;
    }

    try {
      const status = await api.setCaptureProtection(!this.captureProtected);
      this.captureProtected = status.protected;
      this.refreshLabel();
      this.announce(
        this.i18n.tr(this.captureProtected ? 'toolbar.captureProtectedNotice' : 'toolbar.captureOpenNotice'),
      );
    } catch {
      // The state did not change, so the toast must say that instead of claiming a switch.
      this.announce(this.i18n.tr('toolbar.captureFailed'));
    }
  }

  private async loadCaptureState(): Promise<void> {
    try {
      const status = await api.captureStatus();
      this.captureSupported = status.supported;
      this.captureProtected = status.protected;
    } catch {
      // A shell without the command (older build) gets no button — better than a wrong state.
      this.captureSupported = false;
    }
    this.refreshLabel();
  }

  /** A window event, like `kg:locale-changed`: the shell owns where the toast appears. */
  private announce(message: string): void {
    window.dispatchEvent(new CustomEvent('kg:capture-changed', { detail: message }));
  }
}
