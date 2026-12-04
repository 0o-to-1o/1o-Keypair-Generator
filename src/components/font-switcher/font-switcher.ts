import { DropsideMenu } from '../dropside/dropside-menu.ts';
import './font-switcher.scss';

export type FontName = 'raleway' | 'geist';

interface FontChoice {
  id: FontName;
  label: string;
}

const STORAGE_KEY = 'kg:font-family';
const FONT_CHOICES: readonly FontChoice[] = [
  { id: 'raleway', label: 'Raleway' },
  { id: 'geist', label: 'Geist' },
];

let geistFontLoad: Promise<void> | null = null;

function loadGeistFont(): Promise<void> {
  geistFontLoad ??= (async () => {
    const face = new FontFace('Geist', 'url(/src/styles/fonts/Geist-Variable.woff2)', {
      style: 'normal',
      weight: '100 900',
    });
    await face.load();
    document.fonts.add(face);
  })();
  return geistFontLoad;
}

function isFontName(value: string | null): value is FontName {
  return value === 'raleway' || value === 'geist';
}

export class FontSwitcher extends DropsideMenu {
  public static bindables = ['menu'] as const;

  public menu = false;
  public readonly fonts = FONT_CHOICES;
  public current: FontName = 'raleway';
  public geistReady = false;
  public loadFailed = false;

  public get currentLabel(): string {
    return this.fonts.find(font => font.id === this.current)?.label ?? 'Raleway';
  }

  public override attached(): void {
    super.attached();
    this.current = this.readSavedFont();
    void this.prepareGeist();
  }

  public itemClass(font: FontChoice): string {
    return font.id === this.current
      ? 'dropside-item font-switcher__item is-active'
      : 'dropside-item font-switcher__item';
  }

  public preview(font: FontChoice): void {
    if (font.id === 'geist' && !this.geistReady) {
      return;
    }
    this.applyFont(font.id);
  }

  public endPreview(): void {
    this.applyFont(this.current);
  }

  public select(font: FontChoice): void {
    if (font.id === 'geist' && !this.geistReady) {
      return;
    }

    this.current = font.id;
    this.applyFont(font.id);
    try {
      localStorage.setItem(STORAGE_KEY, font.id);
    } catch (error) {
      console.warn('[font-switcher] Could not save the font choice.', error);
    }
    this.closeMenu();
  }

  protected override onClosed(): void {
    this.applyFont(this.current);
  }

  private readSavedFont(): FontName {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return isFontName(saved) ? saved : 'raleway';
    } catch (error) {
      console.warn('[font-switcher] Could not read the saved font choice.', error);
      return 'raleway';
    }
  }

  private async prepareGeist(): Promise<void> {
    try {
      await loadGeistFont();
      this.geistReady = true;
      if (this.current === 'geist') {
        this.applyFont('geist');
      }
    } catch (error) {
      this.loadFailed = true;
      this.current = 'raleway';
      this.applyFont('raleway');
      console.error('[font-switcher] Could not load the local Geist font.', error);
    }
  }

  private applyFont(font: FontName): void {
    document.documentElement.classList.toggle('kg-font-geist', font === 'geist');
  }
}
