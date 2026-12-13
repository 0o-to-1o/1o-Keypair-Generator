import { resolve } from 'aurelia';
import { DropsideMenu } from '../dropside/dropside-menu.ts';
import {
  DesignSystemService,
  DESIGN_SYSTEM_ICONS,
  DESIGN_SYSTEM_LABELS,
  DESIGN_SYSTEM_NAMES,
  type DesignSystemName,
} from '../../services/design-system-service.ts';
import './design-system-switcher.scss';

/**
 * Wahl der Zeichenart — **Classic** (die eigene: Doppelrahmen, runde Ecken) oder **Modern**
 * (Sculta: Haarlinie, zwei Pixel Ecke, Mono für Werte).
 *
 * Aufbau wie `theme-switcher`: Überfahren sieht die andere Zeichenart vor, Klicken wählt sie und
 * merkt sie sich, Verlassen des Panels stellt die gewählte wieder her. Der Unterschied ist nur,
 * *was* umschaltet — eine Palette gegen eine Zeichenart (siehe `design-system-service.ts`).
 */
export class DesignSystemSwitcher extends DropsideMenu {
  public static bindables = ['menu'] as const;

  /** Zeilenvariante: Symbol + Name + die gewählte Zeichenart, für das Menü des Brand-Flippers. */
  public menu = false;

  private readonly designSystemService: DesignSystemService = resolve(DesignSystemService);

  public readonly systems = DESIGN_SYSTEM_NAMES;
  public current: DesignSystemName = this.designSystemService.current;

  public get currentIcon(): string {
    return DESIGN_SYSTEM_ICONS[this.current];
  }

  public iconFor(system: DesignSystemName): string {
    return DESIGN_SYSTEM_ICONS[system];
  }

  public labelFor(system: DesignSystemName): string {
    return DESIGN_SYSTEM_LABELS[system];
  }

  public itemClass(system: DesignSystemName): string {
    return system === this.current
      ? 'dropside-item design-system-switcher__item is-active'
      : 'dropside-item design-system-switcher__item';
  }

  public select(system: DesignSystemName): void {
    this.designSystemService.switchTo(system);
    this.current = system;
    this.closeMenu();
  }

  public preview(system: DesignSystemName): void {
    this.designSystemService.preview(system);
  }

  public endPreview(): void {
    this.designSystemService.clearPreview();
  }

  protected override onClosed(): void {
    // Eine Vorschau darf das Panel nicht überleben — sie ist nicht die Wahl.
    this.designSystemService.clearPreview();
  }
}
