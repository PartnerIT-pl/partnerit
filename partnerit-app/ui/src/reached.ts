// What a decision is about must have been in view before the button that approves it works: the whole command, the
// fingerprint, the consequence, the warning. One rule for every dialog and card that asks for a decision
// (ui/ApproveButton.vue), and for the values a person confirms by connecting (ConnectDialog.vue). In an ordinary window all of
// it is in view at once and nothing changes. In a small window or at a large text size a part can be below the docked row of
// buttons or inside a box that scrolls: the button then says "Show the rest" and brings the next part into view, a view at a
// time, and approves only once every part has been seen. The button that refuses never waits.
//
// A part is an element with words of its own (or a picture). What was seen of it counts until its words change, so a line
// that comes in later (a problem, a measured impact) has to be seen as well, and the rest need not be read again.
import { nextTick, onBeforeUnmount, onMounted, ref, watch, type Ref } from 'vue'
import { keepTop, measureSigns, signOf, startTop } from './scroll-ends'

/** The card or dialog a button decides about; the inner ones first. A question of ssh has its heading outside its body. */
const REGIONS = '.access-delete, .access-entry, .hold, .handover-card, .modal-body, .core-setup'
/** Not what is decided: the controls' own words, the row of buttons, a clock, and what is for a screen reader alone. */
const BESIDE = 'button, select, textarea, script, style, .actions, .hold-decision, .time-left, .visually-hidden, [hidden]'
/** Rounding of the engines' boxes. */
const NEAR = 2
/** What stays in view when the next part is shown, a whole line: one cut in two halves is never read, and the sign of more
 *  covers the last one. */
const overlap = (): number => parseFloat(getComputedStyle(document.documentElement).fontSize) * 1.75

/** So long a question may still move and change its size after it has appeared, while the page around it loads; later, such a
 *  change takes nothing back that was read. */
const LOADING_MS = 2000

/** What a person scrolls with; a press of a screen reader is a click alone. */
const ACTS = ['keydown', 'pointerdown', 'click', 'wheel'] as const

export const regionOf = (button: Element | null): HTMLElement | null => button?.closest<HTMLElement>('.prompt-question') ?? button?.closest<HTMLElement>(REGIONS) ?? null

interface Seen {
  words: string
  /** The stretches of the element that have been in view, in its own pixels. */
  spans: [number, number][]
  done: boolean
  /** How often it was brought into view and nothing more of it came. */
  tries: number
}
/** A part that has not been seen in full: where the unseen begins, in the part and in the window. */
interface Unseen {
  el: HTMLElement
  from: number
  at: number
  bottom: number
}
interface View {
  top: number
  bottom: number
}

const wordsOf = (e: Element): string => [...e.childNodes].map((n) => (n.nodeType === Node.TEXT_NODE ? n.nodeValue : '')).join('')

function partsOf(region: HTMLElement): HTMLElement[] {
  const parts = new Set<HTMLElement>()
  const walk = document.createTreeWalker(region, NodeFilter.SHOW_TEXT)
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    const e = n.parentElement
    if (!e || parts.has(e) || !n.nodeValue?.trim()) continue
    // The words of a closed disclosure are behind its summary, which says what is there.
    const closed = e.closest('details:not([open])')
    if (!e.closest(BESIDE) && !(closed && region.contains(closed) && !e.closest('summary'))) parts.add(e)
  }
  for (const e of region.querySelectorAll<HTMLElement>('img, canvas')) if (!e.closest(BESIDE)) parts.add(e)
  return [...parts]
}

/** What a box shows of its content now: its own edges, less what is docked over them. */
class Views {
  private scrollers = new Map<Element, View | null>()
  constructor(private docked: { el: HTMLElement; end: boolean }[]) {}

  private of(box: Element): View | null {
    let v = this.scrollers.get(box)
    if (v === undefined) {
      // A part without a box of its own (`display: contents`) shows and cuts nothing, whatever its `overflow` says.
      if (box.getClientRects().length && /(auto|scroll|hidden|clip)/.test(getComputedStyle(box).overflowY)) {
        const r = box.getBoundingClientRect()
        v = { top: r.top, bottom: r.bottom - signOf(box, '::after') }
      } else v = null
      this.scrollers.set(box, v)
    }
    return v
  }

  /** The stretch of the window in which `e` can be seen now, as a part of the content of `from`. */
  within(from: Element | null, e: Element): View {
    const v = { top: 0, bottom: window.innerHeight }
    for (let box = from; box; box = box.parentElement) {
      const b = this.of(box)
      if (b) Object.assign(v, { top: Math.max(v.top, b.top), bottom: Math.min(v.bottom, b.bottom) })
    }
    for (const d of this.docked) {
      if (d.el.contains(e)) continue
      const r = d.el.getBoundingClientRect()
      if (d.end) v.bottom = Math.min(v.bottom, r.top - signOf(d.el, '::before'))
      else v.top = Math.max(v.top, r.bottom)
    }
    return v
  }
}

function viewsOf(region: HTMLElement): Views {
  // The side panel's own heading stays over what scrolls under it.
  const head = region.closest('.side-panel')?.querySelector<HTMLElement>('.panel-head')
  const docked = [...(regionOf(region) ?? region).querySelectorAll<HTMLElement>('.actions, .hold-decision, .modal-head'), ...(head ? [head] : [])]
    .filter((el) => el.getClientRects().length > 0 && getComputedStyle(el).position === 'sticky')
    .map((el) => ({ el, end: !el.matches('.modal-head, .panel-head') }))
  return new Views(docked)
}

/** The first stretch of an element of this height that has not been in view, or null. */
function missing(s: Seen, height: number): number | null {
  let to = 0
  for (const [a, b] of [...s.spans].sort((x, y) => x[0] - y[0])) {
    if (a > to + NEAR) break
    to = Math.max(to, b)
  }
  return to >= height - NEAR ? null : to
}

/** Where a part stands in the content around it, whatever is scrolled. */
function placeOf(of: Element): number {
  let at = of.getBoundingClientRect().top
  for (let box = of.parentElement; box; box = box.parentElement) at += box.scrollTop
  return at
}
/** Less than a line: the question has not moved. */
const MOVED = 8

const scrolls = (e: Element): boolean => e.scrollHeight > e.clientHeight + 1 && /(auto|scroll)/.test(getComputedStyle(e).overflowY)

/**
 * `region`: what the button decides about; `key`: when it changes, everything has to be seen again.
 * `look` measures now and is asked at the press, because the last scroll may not have been measured yet.
 */
export function useReached(region: () => HTMLElement | null, key: () => string): { reached: Ref<boolean>; look: () => boolean; bring: () => void } {
  const reached = ref(true)
  let seen = new WeakMap<Element, Seen>()
  let followed: HTMLElement | null = null
  let timer = 0
  let since = 0
  let place = 0
  /** Where the question stands in the window, and whether the person has done anything since it came. */
  let stands = 0
  let acted = false
  const act = () => (acted = true)
  const sizes =
    typeof ResizeObserver === 'function'
      ? new ResizeObserver(() => {
          // While the question finds its place (a bar comes in above it), what flashed by has not been read.
          if (performance.now() - since < LOADING_MS) seen = new WeakMap()
          look()
        })
      : null
  const changes = new MutationObserver(() => soon())

  /** The parts that have not been seen in full, in their order on the page, with the place where the unseen begins. */
  function unseen(of: HTMLElement): Unseen[] {
    const views = viewsOf(of)
    const left: Unseen[] = []
    for (const el of partsOf(of)) {
      const box = el.getBoundingClientRect()
      if (!box.width || !box.height) continue
      // Words that scroll in their own box (a long command, what an agent wrote): all of them count, not the box.
      const own = scrolls(el)
      const r = own ? { top: box.top - el.scrollTop, bottom: box.top - el.scrollTop + el.scrollHeight, height: el.scrollHeight } : box
      const words = wordsOf(el)
      let s = seen.get(el)
      if (!s || s.words !== words) seen.set(el, (s = { words, spans: [], done: false, tries: 0 }))
      if (s.done) continue
      const v = views.within(own ? el : el.parentElement, el)
      const a = Math.max(v.top, r.top) - r.top
      const b = Math.min(v.bottom, r.bottom) - r.top
      if (b > a) s.spans.push([a, b])
      const from = missing(s, r.height)
      if (from === null) Object.assign(s, { done: true, spans: [] })
      else left.push({ el, from, at: r.top + from, bottom: r.bottom })
    }
    return left
  }

  function look(): boolean {
    const of = region()
    follow(of)
    // Not laid out (a closed panel, a tab that is not shown): nothing is seen and nothing is missing yet.
    if (!of?.getClientRects().length || getComputedStyle(of).visibility === 'hidden') return reached.value
    keepTop(of)
    measureSigns(of)
    // A page that loads moves the question under what comes in above it: what was in view for that moment has not been read.
    // The same when the list around it scrolls although nobody scrolled it.
    const now = placeOf(of)
    const at = of.getBoundingClientRect().top
    if ((Math.abs(now - place) > MOVED || (!acted && Math.abs(at - stands) > MOVED)) && performance.now() - since < LOADING_MS) seen = new WeakMap()
    place = now
    stands = at
    reached.value = !unseen(of).length
    return reached.value
  }
  function soon(): void {
    window.clearTimeout(timer)
    timer = window.setTimeout(look)
  }
  function follow(of: HTMLElement | null): void {
    if (of === followed) return
    followed = of
    since = performance.now()
    place = of ? placeOf(of) : 0
    stands = of?.getBoundingClientRect().top ?? 0
    acted = false
    sizes?.disconnect()
    changes.disconnect()
    if (!of) return
    sizes?.observe(of)
    changes.observe(of, { childList: true, subtree: true, characterData: true })
    startTop(of)
  }

  /** Scrolls so that the first unseen part begins at the top of the view, or the last one ends at its end. */
  function bring(): void {
    const of = region()
    if (!of || look()) return
    // The person reads now: from here on nothing is taken back.
    since = -LOADING_MS
    const first = () => unseen(of).find((x) => x.el === next.el)
    const next = unseen(of)[0]
    const before = next.from
    const boxes: HTMLElement[] = []
    for (let box: HTMLElement | null = next.el; box; box = box.parentElement) if (scrolls(box)) boxes.unshift(box)
    let moved = false
    // The outer box first: it brings the inner one into view, which then scrolls by itself.
    for (const [i, box] of boxes.entries()) {
      const now = first()
      if (!now) break
      const v = viewsOf(of).within(box, now.el)
      const room = v.bottom - v.top
      // In a low view the overlap is most of it: with a longer step a line could come only in halves.
      const lap = Math.min(overlap(), room * 0.6)
      const below = boxes[i + 1]
      let by: number
      if (below) {
        // The inner box whole; a taller one from its top while there is more in it, then its end.
        const inner = below.getBoundingClientRect()
        const ended = below.scrollTop + below.clientHeight >= below.scrollHeight - 1
        by = inner.height <= room ? (inner.bottom > v.bottom ? inner.bottom - v.bottom : Math.min(0, inner.top - v.top)) : ended ? inner.bottom - v.bottom : inner.top - v.top
      } else {
        const end = Math.max(...unseen(of).filter((x) => box.contains(x.el)).map((x) => x.bottom))
        by = Math.min(now.at - v.top - lap, end - v.bottom + 8)
        // It begins less than a line under the edge, and the rest of it is out of view.
        if (by < 1 && now.at >= v.top) by = Math.max(now.at - v.top - 4, 0)
      }
      const was = box.scrollTop
      box.scrollTop += by
      moved ||= Math.abs(box.scrollTop - was) >= 1
      look()
      // The outer box alone has shown more of it: that is read first, before the inner one scrolls it away.
      const left = first()
      if (!left || left.from > before + 1) break
    }
    // What no scrolling can show (cut by a box of a fixed height) must not hold the button for good.
    const still = first()
    if (still && still.from <= before + 1) {
      const s = seen.get(still.el)!
      s.tries++
      if (!moved || s.tries > 3) s.done = true
      look()
    }
  }

  watch(
    key,
    () => {
      seen = new WeakMap()
      // The next step of a dialog stands in the same element as the one before it: it is read from its top as well, not from
      // where the step before was scrolled to.
      const of = region()
      if (of && of === followed) startTop(of)
      soon()
    },
    { flush: 'post' },
  )
  // The button of several steps begins or ends to decide.
  watch(region, look, { flush: 'post' })
  onMounted(() => {
    // The dialog around the button opens after the button is mounted.
    void nextTick(look)
    document.addEventListener('scroll', look, { capture: true, passive: true })
    window.addEventListener('resize', soon)
    for (const e of ACTS) document.addEventListener(e, act, { capture: true, passive: true })
  })
  onBeforeUnmount(() => {
    window.clearTimeout(timer)
    sizes?.disconnect()
    changes.disconnect()
    document.removeEventListener('scroll', look, { capture: true })
    window.removeEventListener('resize', soon)
    for (const e of ACTS) document.removeEventListener(e, act, { capture: true })
  })
  return { reached, look, bring }
}
