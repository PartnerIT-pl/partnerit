// How a main view (the audit and incidents views) scrolls: one scroll area, never one inside another (job-j9l).
//
// Normally the head and the filters stay in place and the list under them scrolls in itself. That needs room: when
// the head, the filters and the list's smallest height (10rem) do not fit in the view, as in a small window at a large
// text size, the list stops scrolling in itself and the whole view becomes the one scroll area, the list flowing under
// the head. The view says which it is in `data-flow` (`list` or `whole`); views.css lays it out.
//
// The room is measured, not guessed from the window's size: how tall the head is depends on the width, the language
// and whether the filters are open. The measure does not depend on the mode (the list's place in the view is the
// same in both), and leaving `whole` needs one rem more than entering it, so a view at the edge does not flip back
// and forth when a scroll bar appears.
import { onBeforeUnmount, onMounted, ref, type Ref } from 'vue'

/** The list's smallest height while it scrolls in itself, in rem (views.css: `.main-view .table-region`). */
const LIST_MIN_REM = 10

export function useViewFlow(view: Ref<HTMLElement | null>, list: Ref<HTMLElement | null>) {
  const whole = ref(false)
  let observer: ResizeObserver | null = null

  /** Where the list starts in the view's content, whatever the view is scrolled to. */
  const listOffset = (v: HTMLElement, l: HTMLElement) => l.getBoundingClientRect().top - v.getBoundingClientRect().top + v.scrollTop

  function measure(): void {
    const v = view.value
    const l = list.value
    // A hidden view (display: none) has no size: it keeps its mode until it is shown.
    if (!v || !l || v.clientHeight === 0) return
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16
    const room = v.clientHeight - listOffset(v, l)
    whole.value = whole.value ? room < (LIST_MIN_REM + 1) * rem : room < LIST_MIN_REM * rem
  }

  /** Whether the start of the list is in sight: in `whole` mode the view may have scrolled past it. */
  function listStartShown(): boolean {
    const v = view.value
    const l = list.value
    if (!v || !l || (l.scrollTop ?? 0) >= 8) return false
    return !whole.value || l.getBoundingClientRect().top - v.getBoundingClientRect().top >= -8
  }

  /** Brings the start of the list back into sight, with the head over it. */
  function toListStart(): void {
    list.value?.scrollTo({ top: 0 })
    if (whole.value) view.value?.scrollTo({ top: 0 })
  }

  onMounted(() => {
    measure()
    if (typeof ResizeObserver !== 'function' || !view.value) return
    observer = new ResizeObserver(() => measure())
    observer.observe(view.value)
    // What stands above the list (the head, the filters) changes the list's room without resizing the view; a message
    // shown later above the list is seen as the list's own change of size.
    for (const child of Array.from(view.value.children)) observer.observe(child)
  })
  onBeforeUnmount(() => observer?.disconnect())

  return { whole, measure, listStartShown, toListStart }
}
