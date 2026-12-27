// A dialog's content scrolls under its row of actions, which stays in view (components.css, "the row of actions"); so does
// the first-start screen with the registration of a core (CoreSetup.vue). This module does what the style cannot do in every WebView:
//   - it says that there is more below: `data-more` on the part that scrolls, `row` when the sign belongs on the docked row of
//     actions, `edge` when it belongs on the part's own lower edge. The sign covers what is under it, up to the end of the
//     last line that is whole (`--more-size`): it is never drawn over words, and no line is cut in two;
//   - it keeps the control that has the keyboard out from behind the row. The browser scrolls a focused control into
//     the scrolling part, but does not know that the row covers the end of it. `scroll-padding` would say so, and would
//     also make the browser scroll to the end whenever a button of the row itself is focused, past the question;
//   - a dialog that asks for a decision (it has a button of ui/ApproveButton.vue) opens at its top, also when the keyboard
//     goes to a field further down: what is asked is read first, and typing brings the field into view.
import { nextTick, type ObjectDirective } from 'vue'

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

const rem = (): number => parseFloat(getComputedStyle(document.documentElement).fontSize)
/** The sign at its lowest: the arrow and the line under it. A short window has less room for it (the styles' 25em). */
const signSize = (): number => rem() * (window.innerHeight < 25 * rem() ? 0.75 : 1)
/** A control higher than this (a list, a text field) may be cut: hiding it whole would hide too much. In rem. */
const TALL = 3
/** The sign is never higher than this, whatever stands side by side there. In rem. */
const MOST = 6

/** How high the sign over `edge` has to be to end at the end of a whole line of `content`. */
function sizeOver(content: Element, edge: number, beside: Element | null, from: number): number {
  // `from`: where the part of the content that is in view begins.
  const least = signSize()
  let top = edge - least
  const lines: { top: number; bottom: number }[] = []
  /** What the boxes inside the content (a command, an agent's words) show of theirs. */
  const shows = new Map<Element, { top: number; bottom: number }>([[content, { top: -Infinity, bottom: Infinity }]])
  const shown = (e: Element): { top: number; bottom: number } => {
    let v = shows.get(e)
    if (!v) {
      v = e.parentElement ? shown(e.parentElement) : { top: -Infinity, bottom: Infinity }
      // (A box drawn as its contents only, as the body of a question on its tab, cuts nothing and has no place of its own.)
      if (getComputedStyle(e).overflowY !== 'visible' && e.getClientRects().length) {
        const r = e.getBoundingClientRect()
        v = { top: Math.max(v.top, r.top), bottom: Math.min(v.bottom, r.bottom) }
      }
      shows.set(e, v)
    }
    return v
  }
  const add = (r: DOMRect, v: { top: number; bottom: number }) => {
    if (near(r) && r.top < v.bottom && r.bottom > v.top) lines.push({ top: Math.max(r.top, v.top), bottom: Math.min(r.bottom, v.bottom) })
  }
  const near = (r: DOMRect) => r.width > 1 && r.bottom > edge - MOST * rem() && r.top < edge
  const walk = document.createTreeWalker(content, NodeFilter.SHOW_TEXT)
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    const el = n.parentElement
    if (!el || !n.nodeValue?.trim() || beside?.contains(el) || !near(el.getBoundingClientRect()) || el.closest('.visually-hidden, select, [popover]')) continue
    const range = document.createRange()
    range.selectNodeContents(n)
    for (const r of range.getClientRects()) add(r, shown(el))
  }
  for (const c of content.querySelectorAll('button, input, select, textarea, summary, .badge')) {
    const r = c.getBoundingClientRect()
    // (An open menu lies over the content: it is no part of it.)
    if (!beside?.contains(c) && !c.closest('[popover]') && near(r) && r.height <= TALL * rem()) add(r, shown(c.parentElement!))
  }
  // A box with a surface of its own (a warning): its first line is cut with the box's edge, or only that edge would be left.
  for (const box of content.querySelectorAll('.message, blockquote, .command')) {
    const r = box.getBoundingClientRect()
    if (beside?.contains(box) || !near(r)) continue
    const first = lines.filter((l) => l.top >= r.top - 1 && l.bottom <= r.bottom + 1).sort((a, b) => a.top - b.top)[0]
    if (first && first.bottom <= r.bottom) add(new DOMRect(r.left, r.top, r.width, first.bottom - r.top), shown(box.parentElement!))
  }
  // What stands beside a cut line can be cut by the new end in its turn: some rounds settle it.
  for (let i = 0; i < 8; i++) {
    const cut = lines.filter((l) => l.top < top - 1 && l.bottom > top + 1)
    if (!cut.length) break
    top = Math.min(...cut.map((l) => l.top))
  }
  // In the lowest view the first whole line stays, and the sign gives way to it.
  top = Math.max(top, edge - MOST * rem())
  if (top - from < TALL * rem()) {
    const whole = lines.filter((l) => l.top >= from - 1 && l.bottom <= edge + 1)
    if (whole.length && !whole.some((l) => l.bottom <= top + 1)) {
      top = Math.min(...whole.map((l) => l.bottom))
      for (const l of whole.sort((a, b) => a.bottom - b.bottom)) if (l.top < top - 1 && l.bottom > top) top = l.bottom
      top = Math.min(edge, top)
    }
  }
  return edge - top
}

/** The box around a card that scrolls it. */
function scrollerOf(card: Element): HTMLElement | null {
  let box = card.parentElement
  while (box && !scrolls(box)) box = box.parentElement
  return box
}

/** Puts the sign on `e`, over its docked row or its own lower edge; `row` undefined: nothing is out of view. */
function say(e: HTMLElement, row: Element | null | undefined): void {
  if (row === undefined) {
    delete e.dataset.more
    return
  }
  const from = Math.max(e.getBoundingClientRect().top, scrollerOf(e)?.getBoundingClientRect().top ?? 0)
  const edge = row ? row.getBoundingClientRect().top : e.getBoundingClientRect().bottom - parseFloat(getComputedStyle(e).borderBottomWidth)
  const size = `${Math.round(sizeOver(e, edge, row, from) * 10) / 10}px`
  if (e.style.getPropertyValue('--more-size') !== size) e.style.setProperty('--more-size', size)
  e.dataset.more = row ? 'row' : 'edge'
}

function mark(e: HTMLElement): void {
  // The empty room after the last part is not more to read.
  const last = e.lastElementChild
  const room = last ? parseFloat(getComputedStyle(last).marginBlockEnd) || 0 : 0
  if (!scrolls(e) || e.scrollHeight - e.clientHeight - e.scrollTop <= Math.max(4, room)) return say(e, undefined)
  const row = e.matches(BODIES) ? rowOf(e) : null
  say(e, row && docked(row, e) ? row : null)
}

/** What carries the sign now, each with its measurement: what a person has seen is measured with the sign where it is
 *  (reached.ts), not where it was before the last scroll. */
const signs = new Map<Element, () => void>()
export function measureSigns(part: Element): void {
  for (const [e, measure] of signs) if (e.contains(part) || part.contains(e)) measure()
}
/** How much of a box, or of what is over a docked row, the sign covers now. */
export function signOf(e: Element, which: '::before' | '::after'): number {
  const s = getComputedStyle(e, which)
  return s.content === 'none' || s.content === 'normal' ? 0 : parseFloat(s.height) || 0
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

/** The dialogs that are followed now, by what lets go of the control with the keyboard. */
const followed = new WeakMap<Element, () => void>()

/** Not under the docked heading, and a message that is higher than the room from its first line. */
function fromFirstLine(message: HTMLElement): void {
  const body = message.closest<HTMLElement>(BODIES)
  if (body) {
    const head = body.querySelector(':scope > .modal-head')
    const top = head && getComputedStyle(head).position === 'sticky' ? head.getBoundingClientRect().bottom : body.getBoundingClientRect().top
    const over = top + 0.125 * rem() - message.getBoundingClientRect().top
    if (over > 0) body.scrollTop -= over
  }
}

/** Shows a message that is read before the control that got the keyboard is used (why a connection failed, above the form): the
 *  message is in view, and nothing scrolls the control back over it until the person types or moves the keyboard. */
export function showFirst(message: HTMLElement): void {
  const root = message.closest('dialog')
  message.scrollIntoView({ block: 'nearest' })
  fromFirstLine(message)
  if (root) followed.get(root)?.()
}

/** A message that appears by itself (why a sign-in failed) comes into view whole, by the shortest way, out from behind the docked
 *  row of actions where there is one. The keyboard stays where it is. */
export async function showWhole(find: () => HTMLElement | null): Promise<void> {
  await nextTick()
  const message = find()
  if (!message) return
  message.scrollIntoView({ block: 'nearest' })
  const b = behindRow(message)
  if (b) b.body.scrollTop += b.by
  fromFirstLine(message)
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
  const markAll = () => {
    for (const e of root.querySelectorAll<HTMLElement>(SCROLLERS)) mark(e)
  }
  const measure = () => {
    frame = 0
    atTop()
    if (kept && inside() && !(opening && root.querySelector('[data-decides]'))) uncover()
    height = contentHeight()
    markAll()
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
  followed.set(root, () => (kept = false))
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
  signs.set(root, markAll)
  collect()
  measure()
  return () => {
    signs.delete(root)
    openings.delete(root)
    followed.delete(root)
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

/** A question that stands on the page (an agent's request, a held command, a web page's own dialog, a band under the top bar): its answers stay in view
 *  while the question scrolls under them, in the card or with the panel. `data-more` says that a part of it is still below. */
const CARD_ROW = ':scope > .actions, :scope > .hold-decision, :scope > .hold-decision > .actions, :scope > .web-dialog-form, :scope > .link-band-actions'
const CARD_ROWS = '.actions, .hold-decision'
export function watchCard(card: HTMLElement): () => void {
  let frame = 0
  const measure = () => {
    frame = 0
    const around = scrollerOf(card)
    // The next held command, of which only the top edge is in view: its buttons would stand there with nothing they decide
    // about. They are docked once the card has room for two lines above them.
    if (around && card.matches('.hold') && around.querySelector('.hold') !== card) {
      const answers = [...card.querySelectorAll(CARD_ROWS)].find((e) => e.getClientRects().length > 0)?.getBoundingClientRect().height ?? 0
      const top = card.getBoundingClientRect().top
      const view = around.getBoundingClientRect()
      const peeks = top > view.top + 1 && view.bottom - answers - signSize() - top < 3.5 * rem()
      card.toggleAttribute('data-peek', peeks)
    }
    const row = [...card.querySelectorAll<HTMLElement>(CARD_ROW)].find((e) => getComputedStyle(e).position === 'sticky' && e.getClientRects().length > 0)
    const below = card.scrollHeight - card.clientHeight - card.scrollTop > 4 || (!!row && card.getBoundingClientRect().bottom - row.getBoundingClientRect().bottom > 4)
    say(card, below && row ? row : undefined)
  }
  const soon = () => {
    frame ||= requestAnimationFrame(measure)
  }
  const sizes = typeof ResizeObserver === 'function' ? new ResizeObserver(soon) : null
  const around = scrollerOf(card)
  for (const e of [card, ...card.children, ...(around ? [around] : [])]) sizes?.observe(e)
  // The side panel scrolls around the card, and its height is the window's.
  document.addEventListener('scroll', soon, { capture: true, passive: true })
  window.addEventListener('resize', soon)
  signs.set(card, measure)
  soon()
  return () => {
    signs.delete(card)
    cancelAnimationFrame(frame)
    sizes?.disconnect()
    document.removeEventListener('scroll', soon, { capture: true })
    window.removeEventListener('resize', soon)
  }
}

/** `v-card`: watchCard for a card of a list. */
const cards = new WeakMap<HTMLElement, () => void>()
export const vCard: ObjectDirective<HTMLElement> = {
  mounted: (card) => void cards.set(card, watchCard(card)),
  beforeUnmount: (card) => cards.get(card)?.(),
}

/** `v-more`: a box that scrolls its content (a side panel, the bands under the top bar, a list in one of them, the lines above
 *  a terminal) says with `data-more` that there is more below its lower edge (components.css). `v-more="false"`: not now (a tab
 *  that shows a remote desktop, whose picture the sign would cover). */
const boxes = new WeakMap<HTMLElement, () => void>()
const quiet = new WeakSet<HTMLElement>()
const ask = (box: HTMLElement, value: boolean | undefined) => (value === false ? quiet.add(box) : quiet.delete(box))
export const vMore: ObjectDirective<HTMLElement, boolean | undefined> = {
  mounted(box, { value }) {
    ask(box, value)
    let frame = 0
    const measure = () => {
      frame = 0
      if (quiet.has(box)) say(box, undefined)
      else mark(box)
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
    signs.set(box, measure)
    boxes.set(box, () => {
      signs.delete(box)
      cancelAnimationFrame(frame)
      sizes?.disconnect()
      changes.disconnect()
    })
  },
  updated(box, { value, oldValue }) {
    if (value === oldValue) return
    ask(box, value)
    signs.get(box)?.()
  },
  beforeUnmount(box) {
    boxes.get(box)?.()
  },
}

/** Brings a part of a dialog to its top, under the docked heading. The last part cannot always come so high: then what stands
 *  before it is not cut by the heading, but whole or out of view. */
export function showPart(part: HTMLElement): void {
  part.scrollIntoView({ block: 'start' })
  const body = part.closest<HTMLElement>(BODIES)
  const head = body?.querySelector(':scope > .modal-head')
  if (!body || !head || getComputedStyle(head).position !== 'sticky') return
  const under = head.getBoundingClientRect().bottom
  const cut = [...body.querySelectorAll('button, input, select, summary')]
    .filter((e) => !head.contains(e))
    .map((e) => e.getBoundingClientRect())
    .filter((r) => r.top < under && r.bottom > under + 1 && r.height <= TALL * rem())
  if (cut.length) body.scrollTop -= under - Math.min(...cut.map((r) => r.top)) + 4
}

/** For `@vue:mounted` of the message that says why a dialog's action was refused: it is above the docked row of actions,
 *  so in a low window it would come in under the row, unseen. */
export function showRefusal(message: { el: unknown }): void {
  if (message.el instanceof HTMLElement) message.el.scrollIntoView({ block: 'nearest' })
}
