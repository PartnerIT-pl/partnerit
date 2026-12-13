// Which input the person used last: the pointer or the keyboard, kept on the root element as `data-input`.
//
// After some actions the page moves the keyboard to a line of text that says what happened (a `role=status` or
// `role=alert` element with tabindex="-1"), so a screen reader reads it and the next Tab starts from there. Whether that
// text shows a focus ring is left to `:focus-visible` in principle, but the engines differ on focus moved by script:
// when the button that was clicked is gone (or, in WebKit, was never focused by the click), a click can still end in a
// ring that is the loudest thing on the line. base.css takes the ring away from such a text while `data-input` says
// the last input was the pointer; after a key press, and before any input at all, the ring stays (WCAG 2.4.7: a
// keyboard user sees where the keyboard is).
const MODIFIERS = new Set(['Shift', 'Control', 'Alt', 'Meta', 'AltGraph', 'CapsLock'])

export function trackInputModality(root: HTMLElement = document.documentElement): void {
  document.addEventListener('pointerdown', () => (root.dataset.input = 'pointer'), { capture: true, passive: true })
  document.addEventListener(
    'keydown',
    (e) => {
      // A modifier alone is often half of a pointer gesture (Ctrl+click); it does not move the keyboard anywhere.
      if (!MODIFIERS.has(e.key)) root.dataset.input = 'keyboard'
    },
    { capture: true, passive: true },
  )
}
