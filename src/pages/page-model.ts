export interface PageModel {
  revealed: boolean;
  onToggleReveal: () => void;
  /**
   * `true` inside the Tauri shell — desktop **and** Android (`__TAURI_INTERNALS__` is present).
   * Pages need it because the desktop window draws its own title bar with the brand in it, so a
   * page header would show the same thing twice.
   */
  isTauri: boolean;
}
