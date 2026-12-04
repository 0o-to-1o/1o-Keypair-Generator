import { resolve } from 'aurelia';
import { DropsideMenu } from '../dropside/dropside-menu.ts';
import { THEME_ICONS, THEME_LABELS, THEME_NAMES, ThemeService, type ThemeName } from '../../services/theme-service.ts';
import './theme-switcher.scss';

/**
 * Theme picker of the toolbar — the 0o five-theme switcher.
 *
 * Hovering an entry previews the theme (the app repaints, nothing is committed); clicking commits
 * it and remembers the choice; leaving the panel or closing it restores the committed theme.
 */
export class ThemeSwitcher extends DropsideMenu {
  public static bindables = ['menu'] as const;

  /** Row variant: icon + label + the committed theme, for the flipper's vertical menu. */
  public menu = false;

  private readonly themeService: ThemeService = resolve(ThemeService);

  public readonly themes = THEME_NAMES;
  public current: ThemeName = this.themeService.current;

  public get currentIcon(): string {
    return THEME_ICONS[this.current];
  }

  public iconFor(theme: ThemeName): string {
    return THEME_ICONS[theme];
  }

  public labelFor(theme: ThemeName): string {
    return THEME_LABELS[theme];
  }

  public itemClass(theme: ThemeName): string {
    return theme === this.current
      ? 'dropside-item theme-switcher__item is-active'
      : 'dropside-item theme-switcher__item';
  }

  public select(theme: ThemeName): void {
    this.themeService.switchTheme(theme);
    this.current = theme;
    this.closeMenu();
  }

  public preview(theme: ThemeName): void {
    this.themeService.preview(theme);
  }

  public endPreview(): void {
    this.themeService.clearPreview();
  }

  protected override onClosed(): void {
    // A preview must not survive the panel.
    this.themeService.clearPreview();
  }
}
