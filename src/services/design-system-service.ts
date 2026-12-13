// Designsprache — **nicht** das Theme.
//
// Ein Theme ist eine Palette (`body.theme-<name>`, siehe `themes.scss`); eine Designsprache ist
// eine Zeichenart: Eckenradius, Linienstärke, welche Schrift Werte tragen. Beides muss sich
// unabhängig kombinieren lassen („Modern + Dark" ist eine gültige Wahl), deshalb liegt die
// Designsprache an `<html>` und nicht am `body`-Theme.
//
// Die eine Regel, die zählt: die Wahl wird **vor** dem ersten Bild angewendet (`main.ts`), sonst
// sieht man beim Start kurz die falsche Zeichenart — genau das Problem, das `ThemeService` schon
// für die Palette löst.

export const DESIGN_SYSTEM_NAMES = ['classic', 'modern'] as const;
export type DesignSystemName = (typeof DESIGN_SYSTEM_NAMES)[number];

/** „Classic" ist die eigene Zeichenart der App und bleibt die Vorgabe. */
export const DEFAULT_DESIGN_SYSTEM: DesignSystemName = 'classic';

/** Lucide-Name je Sprache — `frame` (Doppelrahmen) gegen `drafting-compass` (Zeichnung). */
export const DESIGN_SYSTEM_ICONS: Record<DesignSystemName, string> = {
  classic: 'frame',
  modern: 'drafting-compass',
};

/** Stilnamen, keine Sätze — wie `THEME_LABELS` bleiben sie unübersetzt. */
export const DESIGN_SYSTEM_LABELS: Record<DesignSystemName, string> = {
  classic: 'Classic',
  modern: 'Modern',
};

const DESIGN_SYSTEM_STORAGE_KEY = 'kg:design-system';

export const isDesignSystemName = (value: unknown): value is DesignSystemName =>
  typeof value === 'string' && (DESIGN_SYSTEM_NAMES as readonly string[]).includes(value);

export class DesignSystemService {
  /** Was gerade auf dem Schirm steht (darf eine Vorschau beim Zeigen sein). */
  public current: DesignSystemName = DEFAULT_DESIGN_SYSTEM;
  /** Was gewählt ist — der Wert, zu dem eine Vorschau zurückfällt. */
  private committed: DesignSystemName = DEFAULT_DESIGN_SYSTEM;

  public init(): void {
    let stored: string | null = null;
    try {
      stored = localStorage.getItem(DESIGN_SYSTEM_STORAGE_KEY);
    } catch {
      stored = null;
    }
    const name = isDesignSystemName(stored) ? stored : DEFAULT_DESIGN_SYSTEM;
    this.committed = name;
    this.apply(name);
  }

  public apply(name: DesignSystemName): void {
    const root = document.documentElement;
    for (const system of DESIGN_SYSTEM_NAMES) {
      root.classList.remove(`design-${system}`);
    }
    root.classList.add(`design-${name}`);
    // Für alles, was in TypeScript nachfragt (und für `:has`-freie Sonderfälle in CSS).
    root.dataset.designSystem = name;
    this.current = name;
  }

  /** Zeigen = ansehen, nicht wählen: der Umschalter malt beim Überfahren die andere Zeichenart. */
  public preview(name: DesignSystemName): void {
    if (name !== this.current) {
      this.apply(name);
    }
  }

  public clearPreview(): void {
    if (this.current !== this.committed) {
      this.apply(this.committed);
    }
  }

  public switchTo(name: DesignSystemName): void {
    this.apply(name);
    this.committed = name;
    try {
      localStorage.setItem(DESIGN_SYSTEM_STORAGE_KEY, name);
    } catch {
      // Eine gesperrte Ablage ist kein Grund, die Wahl für diese Sitzung zu verlieren.
    }
  }
}
