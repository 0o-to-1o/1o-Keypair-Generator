// Scrollbars only show their thumb while something moves: the capture-phase listener marks the
// scrolling element with `is-scrolling` (see `src/styles/_scrollbar.scss`) and removes the class
// again shortly after the last scroll event.

const HIDE_AFTER_MS = 900;

let installed = false;
const timers = new WeakMap<Element, ReturnType<typeof setTimeout>>();

export function installScrollbarAutoHide(): void {
  if (installed) {
    return;
  }
  installed = true;
  document.addEventListener(
    'scroll',
    event => {
      const target = event.target;
      const element = target instanceof Element ? target : document.documentElement;
      element.classList.add('is-scrolling');
      const existing = timers.get(element);
      if (existing) {
        clearTimeout(existing);
      }
      timers.set(
        element,
        setTimeout(() => {
          element.classList.remove('is-scrolling');
          timers.delete(element);
        }, HIDE_AFTER_MS),
      );
    },
    { capture: true, passive: true },
  );
}
