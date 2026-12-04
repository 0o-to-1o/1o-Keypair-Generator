// Theme handling, ported from `0o-frontend/src/services/theme-service.ts`.
//
// A theme is nothing but a class on `<body>` (`theme-<name>`); every colour in the app is a
// CSS custom property emitted by `src/styles/themes.scss`. Nothing here touches the DOM of a
// component, so a theme change costs exactly one class swap.

export const THEME_NAMES = ['black', 'dark', 'burnedpaper', 'light', 'white'] as const;
export type ThemeName = (typeof THEME_NAMES)[number];

/** Same default as 0o: the paper theme. */
export const DEFAULT_THEME: ThemeName = 'burnedpaper';

/** Lucide icon per theme — the same mapping 0o uses. */
export const THEME_ICONS: Record<ThemeName, string> = {
  black: 'moon-star',
  dark: 'moon',
  burnedpaper: 'flame',
  light: 'sun-medium',
  white: 'sun',
};

/** Style names, not sentences — 0o leaves them untranslated too. */
export const THEME_LABELS: Record<ThemeName, string> = {
  black: 'Black',
  dark: 'Dark',
  burnedpaper: 'Burned paper',
  light: 'Light',
  white: 'White',
};

const THEME_STORAGE_KEY = 'kg:theme';

export const isThemeName = (value: unknown): value is ThemeName =>
  typeof value === 'string' && (THEME_NAMES as readonly string[]).includes(value);

export class ThemeService {
  /** What is on screen right now (may be a hover preview). */
  public current: ThemeName = DEFAULT_THEME;
  /** What is committed — the value a preview falls back to. */
  private committed: ThemeName = DEFAULT_THEME;

  public init(): void {
    let stored: string | null = null;
    try {
      stored = localStorage.getItem(THEME_STORAGE_KEY);
    } catch {
      stored = null;
    }
    const theme = isThemeName(stored) ? stored : DEFAULT_THEME;
    this.committed = theme;
    this.apply(theme);
  }

  public apply(name: ThemeName): void {
    const body = document.body;
    for (const theme of THEME_NAMES) {
      body.classList.remove(`theme-${theme}`);
    }
    body.classList.add(`theme-${name}`);
    // Native widgets (scrollbars, spinners, date pickers) follow this.
    document.documentElement.style.colorScheme = name === 'black' || name === 'dark' ? 'dark' : 'light';
    this.current = name;
  }

  /** Hover feedback: show a theme without committing it. */
  public preview(name: ThemeName): void {
    if (name !== this.current) {
      this.apply(name);
    }
  }

  public clearPreview(): void {
    if (this.current !== this.committed) {
      this.apply(this.committed);
    }
  }

  public switchTheme(name: ThemeName): void {
    this.apply(name);
    this.committed = name;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, name);
    } catch {
      // A blocked storage is not a reason to lose the theme for this session.
    }
  }
}
