// Whether a person sees an element, for the window's self-test and the checks of the preview (scripts/preview-shots.mjs), so both
// judge by the same rule. An element that exists, is `open` or even modal says nothing about it: a modal dialog inside a hidden
// part of the page has no box, and still makes everything outside it inert (job-g36s). No imports: the preview loads it by itself.

/** Null when the element has a box and is what stands at its centre; otherwise what is wrong. */
export function notSeen(el: Element | null | undefined): string | null {
  if (!el) return 'it does not exist'
  const r = el.getBoundingClientRect()
  if (r.width < 1 || r.height < 1) return 'it has no box: a part of the page around it is hidden'
  const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
  if (!at) return 'its centre is outside the window'
  return el.contains(at) ? null : `<${at.tagName.toLowerCase()} class="${at.getAttribute('class') ?? ''}"> stands over its centre`
}

/** The person's close request, as Escape makes it: a key that a script sends does not close a dialog. */
export function requestClose(dialog: HTMLDialogElement): void {
  if (typeof dialog.requestClose === 'function') dialog.requestClose()
  else dialog.dispatchEvent(new Event('cancel', { cancelable: true }))
}
