/**
 * Der Name eines ausgelieferten Artefakts — **eine** Regel für alle Build-Skripte.
 *
 * **Jede Datei trägt eine echte Endung.** Das ist keine Kosmetik: der Save-Dialog eines Browsers
 * liest den letzten Punkt als Dateityp, und ein Name wie
 * `1o-keypair-generator-0.6.22-darwin-arm64-portable-rust-test` wird dort zu
 * `.22-darwin-arm64-portable-rust-test` — Windows bietet dafür kein Programm an, macOS hat nichts,
 * womit es die Datei öffnet (gemeldet 2026-12-12 an den Release-Assets).
 *
 * Deshalb prüft `publish-downloads.mjs` **jedes** gesammelte Artefakt gegen diese Datei und bricht
 * ab, statt etwas Endungsloses zu veröffentlichen. Die Sperre gilt damit für jedes künftige
 * Build-Skript, nicht nur für `build-portable.mjs`.
 */

/** Endung ohne Punkt, klein (`…-portable.BIN` → `bin`); leer, wenn es keine gibt. */
export function extensionOf(fileName) {
  const match = String(fileName ?? '').match(/\.([A-Za-z0-9]+)$/);
  return (match?.[1] ?? '').toLowerCase();
}

/**
 * Eine **Liste**, keine Heuristik: `…-portable-rust-test` endet auf `test`, `…-v0.6.22-linux-x64`
 * auf `x64` — beides sieht wie eine Endung aus und ist keine. Was hier nicht steht, veröffentlicht
 * der Publisher nicht: er nennt den Namen und bricht ab, und ein neues Format wird bewusst ergänzt
 * (wie `ARTEFACT` in `build-installer.mjs`). `sha256` fehlt absichtlich — eine Prüfsumme ist kein
 * Artefakt.
 */
const KNOWN_EXTENSIONS = new Set([
  'exe',
  'msi',
  'deb',
  'rpm',
  'appimage',
  'dmg',
  'pkg',
  'apk',
  'aab',
  'zip',
  'xpi',
  'bin',
  'tar',
  'gz',
  'xz',
]);

/** Trägt der Name eine **echte** Endung? */
export function hasRealExtension(fileName) {
  return KNOWN_EXTENSIONS.has(extensionOf(fileName));
}
