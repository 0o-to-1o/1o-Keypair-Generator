// Minimal Lucide wrapper — ported from `0o-frontend/src/components/themed-icons/Lucide/`.
//
// Difference to 0o: only the icons this app uses are imported. `import * as icons from 'lucide'`
// would pull the whole set (several MB) into an app whose entire bundle is ~300 kB.
//
// Usage: `<lucide icon="flame"></lucide>` or `<lucide icon.bind="'eye'"></lucide>`.

import {
  BookOpenText,
  Brackets,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  ClipboardPaste,
  Copy,
  createElement,
  Dices,
  // Die zwei Zeichenarten im Umschalter: `frame` = Doppelrahmen (Classic), `drafting-compass` =
  // Zeichnung (Modern). Beide werden **nur** dort gebraucht, deshalb stehen sie einzeln hier.
  DraftingCompass,
  Eye,
  EyeOff,
  FileJson,
  Flame,
  Frame,
  Info,
  Languages,
  Lens,
  Minus,
  Moon,
  MoonStar,
  Palette,
  Sparkles,
  Square,
  Sun,
  SunMedium,
  TriangleAlert,
  Type,
  Video,
  VideoOff,
  X,
  type IconNode,
} from 'lucide';
import './lucide.scss';

const ICONS: Record<string, IconNode> = {
  // Documentation: an open book with lines — reads as "text", not as a page or a file.
  'book-open-text': BookOpenText,
  brackets: Brackets,
  check: Check,
  // Disclosure chevrons (JSON preview): down while closed, up while open. Without the entries the
  // fallback below drew a **palette** — the toggle looked like a design button.
  'chevron-down': ChevronDown,
  'chevron-right': ChevronRight,
  'chevron-up': ChevronUp,
  'clipboard-paste': ClipboardPaste,
  copy: Copy,
  dices: Dices,
  // Design system: Classic is a frame (the double rule), Modern is the drawing compass.
  'drafting-compass': DraftingCompass,
  frame: Frame,
  eye: Eye,
  'eye-off': EyeOff,
  // The drop overlay: a dragged `0o.card-backup` lands as a JSON file, not as a generic page.
  'file-json': FileJson,
  flame: Flame,
  // The tooltip mark next to a field label ("what does this knob mean?").
  info: Info,
  languages: Languages,
  lens: Lens,
  minus: Minus,
  moon: Moon,
  'moon-star': MoonStar,
  palette: Palette,
  square: Square,
  sparkles: Sparkles,
  sun: Sun,
  'sun-medium': SunMedium,
  type: Type,
  // Warnings on the invoice itself — a silent address change has to be visible.
  'triangle-alert': TriangleAlert,
  // Screen-capture guard: `video` while the window may be recorded, `video-off` while it may not.
  video: Video,
  'video-off': VideoOff,
  x: X,
};

export class Lucide {
  public static bindables = ['icon', 'size', 'strokeWidth'] as const;

  public icon = '';
  public size = 24;
  public strokeWidth = 1.5;

  public iconName = '';
  public iconHtml = '';

  public attached(): void {
    this.render();
  }

  public iconChanged(): void {
    this.render();
  }

  private render(): void {
    const node = ICONS[this.icon];
    this.iconName = this.icon;
    if (!node) {
      // Unknown name: fall back to the palette so a typo is visible, not invisible.
      this.iconHtml = createElement(Palette, { width: this.size, height: this.size }).outerHTML;
      return;
    }
    const attributes = { width: this.size, height: this.size, 'stroke-width': this.strokeWidth };
    this.iconHtml = createElement(node, attributes as Parameters<typeof createElement>[1]).outerHTML;
  }
}
