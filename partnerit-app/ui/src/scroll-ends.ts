// A dialog's content scrolls under its row of actions, which stays in view (components.css, "the row of actions"); so does
// the first-start screen with the registration of a core (CoreSetup.vue). This module does what the style cannot do in every WebView:
//   - it says that there is more below: `data-more` on the part that scrolls, `row` when the fade and the line belong
//     on the docked row of actions, `edge` when they belong on the part's own lower edge;
//   - it keeps the control that has the keyboard out from behind the row. The browser scrolls a focused control into
//     the scrolling part, but does not know that the row covers the end of it. `scroll-padding` would say so, and would
//     also make the browser scroll to the end whenever a button of the row itself is focused, past the question;
//   - a dialog that asks for a decision (it has a button of ui/ApproveButton.vue) opens at its top, also when the keyboard
//     goes to a field further down: what is asked is read first, and typing brings the field into view.
import type { ObjectDirective } from 'vue'

const BODIES = '.modal-body, .prompt-question, .core-setup'
const SCROLLERS = `${BODIES}, .modal-scroll`

/** What a person does in a dialog, as opposed to the dialog itself. */
const ACTS = ['keydown', 'pointerdown', 'click', 'wheel', 'input'] as const
/** So long after it opens a scroll without any of them is the engine's, to the control that got the keyboard (which can get it
 *  again when the keyboard has rested after the question before). Later one can be a screen reader's, which is left alone. */
const OPENING_MS = 3000
/** So long after it opens its button knows whether a part is still out of view. */
const READ_MS = 400

/** It scrolls its content now (a part without a box of its own does not, whatever its `overflow` says). */
const scrolls = (e: Element): boolean => e.getClientRects().length > 0 && /(auto|scroll)/.test(getComputedStyle(e).overflowY)

/** The row of actions that stays in view at the end of this dialog body, if it has one now. */
function rowOf(body: Element): HTMLElement | null {
  return [...body.querySelectorAll<HTMLElement>('.actions')].find((a) => a.getClientRects().length > 0 && getComputedStyle(a).position === 'sticky') ?? null
}

/** The row is at the end of the visible part now. */
const docked = (row: Element, body: Element): boolean => {
  const r = row.getBoundingClientRect()
  const b = body.getBoundingClientRect()
  // A part of the row (the time left, in a short window) can stand under the visible part.
  return r.bottom > b.bottom - 2 && r.top < b.bottom
}

function mark(e: HTMLElement): void {
  if (!scrolls(e) || e.scrollHeight - e.clientHeight - e.scrollTop <= 4) {
    delete e.dataset.more
    return
  }
  const row = e.matches(BODIES) ? rowOf(e) : null
  e.dataset.more = row && docked(row, e) ? 'row' : 'edge'
}

/** How far the body has to scroll to bring a control out from behind the row, with the width of the fade above it. */
function behindRow(el: Element | null): { body: HTMLElement; by: number } | null {
  // The body that scrolls now: in a short window the whole question on a tab does, not the part under its heading.
  let body = el?.closest<HTMLElement>(BODIES) ?? null
  while (body && !scrolls(body)) body = body.parentElement?.closest<HTMLElement>(BODIES) ?? null
  const row = body && rowOf(body)
  if (!el || !body || !row || row.contains(el)) return null
  const target = (el.closest('label') ?? el).getBoundingClientRect()
  const edge = row.getBoundingClientRect()
  const hidden = target.bottom + parseFloat(getComputedStyle(document.documentElement).fontSize) - edge.top
  const box = body.getBoundingClientRect()
  // Under a row that is not docked (the steps after a question of the installation): nothing covers it.
  if (hidden <= 0 || (target.top >= edge.bottom && !docked(row, body))) return null
  const by = Math.min(hidden, target.top - box.top)
  return by > 1 ? { body, by } : null
}

function uncover(): void {
  const b = behindRow(document.activeElement)
  if (b) b.body.scrollTop += b.by
}

/** The dialogs that open now: each puts itself back to its top. */
const openings = new WeakMap<Element, { top: () => void; again: (question: Element) => void }>()

/** A dialog that has just opened is at its top now; asked before anybody measures what a person sees in it (reached.ts). */
export function keepTop(part: Element): void {
  const root = part.closest('dialog')
  if (root) openings.get(root)?.top()
}

/** A question that comes into a dialog already open (a step of the wizard, what a link turned out to be): it is read from its
 *  own top too, whatever the dialog was scrolled to and whichever field took the keyboard. */
export function startTop(question: Element): void {
  const root = question.closest('dialog')
  if (root) openings.get(root)?.again(question)
}

/** Follows the scrolling parts inside a dialog until the returned function is called. */
export function watchScrollEnds(root: HTMLElement): () => void {
  let frame = 0
  /** The focused control was in view until now: content that grows above it must not push it behind the row. After the
   *  person has scrolled it away, it stays where they put it. */
  let kept = true
  /** The height of the content at the last measurement. */
  let height = 0
  const contentHeight = () => [...root.querySelectorAll(BODIES)].reduce((sum, e) => sum + e.scrollHeight, 0)
  const inside = () => root.contains(document.activeElement)
  /** Nobody has done anything in it yet: only the dialog itself moves the keyboard, and that scrolls nothing away. */
  let opening = true
  const bodies = () => [...root.querySelectorAll<HTMLElement>(SCROLLERS)]
  let since = performance.now()
  /** The part of a longer content that is asked now; null: the dialog's own top. */
  let asked: Element | null = null
  const atTop = () => {
    if (!opening || performance.now() - since > OPENING_MS || !root.querySelector('[data-decides]')) return
    for (const e of bodies()) {
      const inside = asked?.isConnected && asked !== e && e.contains(asked)
      const to = inside ? e.scrollTop + asked!.getBoundingClientRect().top - e.getBoundingClientRect().top : 0
      if (Math.abs(e.scrollTop - to) >= 1) e.scrollTop = to
    }
  }
  const acts = () => (opening = false)
  /** Everything it asks about has been in view from its top (reached.ts): the field with the keyboard may come out whole. */
  const read = () => {
    if (!opening || !root.querySelector('[data-decides]') || root.querySelector('[data-decides][data-step="show"]')) return
    opening = false
    uncover()
  }
  let reading = window.setTimeout(read, READ_MS)
  const measure = () => {
    frame = 0
    atTop()
    if (kept && inside() && !(opening && root.querySelector('[data-decides]'))) uncover()
    height = contentHeight()
    for (const e of root.querySelectorAll<HTMLElement>(SCROLLERS)) mark(e)
  }
  const soon = () => {
    frame ||= requestAnimationFrame(measure)
  }
  const sizes = typeof ResizeObserver === 'function' ? new ResizeObserver(soon) : null
  const collect = () => {
    sizes?.disconnect()
    for (const e of root.querySelectorAll(SCROLLERS)) {
      sizes?.observe(e)
      // The form of a question (and in a short window its body) has no box of its own (`display: contents`): its parts
      // are followed.
      for (const part of e.querySelectorAll(':scope > *, :scope > .modal-body > *, :scope > .modal-body > .prompt-form > *, :scope > .prompt-form > *')) sizes?.observe(part)
    }
    soon()
  }
  const changes = new MutationObserver(collect)
  const onFocus = () => {
    kept = true
    if (opening && root.querySelector('[data-decides]')) return soon()
    uncover()
  }
  const onScroll = () => {
    atTop()
    // A scroll that comes with a change of the content is the browser's, not the person's.
    if (contentHeight() === height) kept = !inside() || !behindRow(document.activeElement)
    soon()
  }
  changes.observe(root, { childList: true, subtree: true })
  root.addEventListener('scroll', onScroll, { capture: true, passive: true })
  root.addEventListener('focusin', onFocus)
  for (const e of ACTS) root.addEventListener(e, acts, { capture: true, passive: true })
  root.addEventListener('input', onFocus)
  openings.set(root, {
    top: atTop,
    again: (question) => {
      opening = true
      since = performance.now()
      asked = question
      atTop()
      window.clearTimeout(reading)
      reading = window.setTimeout(read, READ_MS)
    },
  })
  collect()
  measure()
  return () => {
    openings.delete(root)
    window.clearTimeout(reading)
    cancelAnimationFrame(frame)
    sizes?.disconnect()
    changes.disconnect()
    root.removeEventListener('scroll', onScroll, { capture: true })
    root.removeEventListener('focusin', onFocus)
    for (const e of ACTS) root.removeEventListener(e, acts, { capture: true })
    root.removeEventListener('input', onFocus)
  }
}

/** The question of an agent on its tab or in the side panel (`.handover-card`): its answers stay in view while the question
 *  scrolls under them, in the card or with the panel. `data-more` says that a part of it is still below the answers. */
export function watchCard(card: HTMLElement): () => void {
  let frame = 0
  const measure = () => {
    frame = 0
    const row = card.querySelector(':scope > .actions')
    const below = card.scrollHeight - card.clientHeight - card.scrollTop > 4 || (!!row && card.getBoundingClientRect().bottom - row.getBoundingClientRect().bottom > 4)
    if (below) card.dataset.more = 'row'
    else delete card.dataset.more
  }
  const soon = () => {
    frame ||= requestAnimationFrame(measure)
  }
  const sizes = typeof ResizeObserver === 'function' ? new ResizeObserver(soon) : null
  for (const e of [card, ...card.children]) sizes?.observe(e)
  // The side panel scrolls around the card, and its height is the window's.
  document.addEventListener('scroll', soon, { capture: true, passive: true })
  window.addEventListener('resize', soon)
  soon()
  return () => {
    cancelAnimationFrame(frame)
    sizes?.disconnect()
    document.removeEventListener('scroll', soon, { capture: true })
    window.removeEventListener('resize', soon)
  }
}

/** `v-more`: a box that scrolls its content (the bands under the top bar, a list in one of them, the lines above a terminal)
 *  says with `data-more` that there is more below its lower edge (components.css). */
const boxes = new WeakMap<HTMLElement, () => void>()
export const vMore: ObjectDirective<HTMLElement> = {
  mounted(box) {
    let frame = 0
    const measure = () => {
      frame = 0
      mark(box)
    }
    const soon = () => {
      frame ||= requestAnimationFrame(measure)
    }
    const sizes = typeof ResizeObserver === 'function' ? new ResizeObserver(soon) : null
    const collect = () => {
      sizes?.disconnect()
      for (const e of [box, ...box.children]) sizes?.observe(e)
      soon()
    }
    const changes = new MutationObserver(collect)
    changes.observe(box, { childList: true })
    box.addEventListener('scroll', soon, { passive: true })
    collect()
    boxes.set(box, () => {
      cancelAnimationFrame(frame)
      sizes?.disconnect()
      changes.disconnect()
    })
  },
  beforeUnmount(box) {
    boxes.get(box)?.()
  },
}

/** For `@vue:mounted` of the message that says why a dialog's action was refused: it is above the docked row of actions,
 *  so in a low window it would come in under the row, unseen. */
export function showRefusal(message: { el: unknown }): void {
  if (message.el instanceof HTMLElement) message.el.scrollIntoView({ block: 'nearest' })
}
