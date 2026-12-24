// What the person's keys and clicks say, for the parts of the window that give the keyboard away:
//   - whether the person is working with the keys now, and where (`typingElsewhere`): a question they did not cause then
//     waits visibly instead of taking the keyboard (question-turn.ts);
//   - whether a dialog or a question went away by the person's own act (`actOn`): Enter, a button, Escape, a click
//     elsewhere, a shortcut of the window. When it went by itself, the keys the person still presses are kept from every
//     other place (keyboard-hold.ts);
//   - the repeats of a key held down go only to where the press began: a dialog that opens or closes meanwhile leaves none
//     of them to a terminal or to the next question.
// Only the fact that something was typed is kept, never what.
import { stillTyping, type LastKey } from './question-rules'

const MODIFIERS = new Set(['Shift', 'Control', 'Alt', 'Meta', 'AltGraph', 'CapsLock'])
const TEXT = 'textarea, [contenteditable=true], input:not([type=button], [type=checkbox], [type=radio], [type=submit], [type=reset], [type=file], [type=range], [type=color])'
const REMOTE = '.xterm, .desktop-canvas'
const PRESSES = 'button, a, summary, [role=button], [role=menuitem], [role=tab], [role=option], input[type=submit], input[type=button]'

/** A dialog, or a question inside a view: what `actOn` is asked about. */
const PARTS = 'dialog, [data-keys]'

export interface Acts {
  /** Something was typed in it. */
  typed: boolean
  /** The person's last act in it, or beside it, ends it: nothing they typed is on the way. */
  acted: boolean
}
const acts = new WeakMap<Element, Acts>()

/** When the person pressed a key last. */
let keyAt = -Infinity
/** The last key or click in something the person types or works on: a terminal, a desktop, a field. None once they have sent a
 *  form or pressed a button elsewhere: what comes next may take the keyboard. */
let last: { at: number; enter: boolean; on: 'field' | 'button' | 'terminal' | 'desktop' } | null = null
let held: { code: string; part: Element } | null = null

const elementOf = (e: Event): Element | null => (e.target instanceof Element ? e.target : null)

function note(part: Element, change: Partial<Acts>): void {
  acts.set(part, { ...(acts.get(part) ?? { typed: false, acted: false }), ...change })
}

/** Every part around `el`, the nearest first. */
function* partsOf(el: Element | null): Generator<Element> {
  for (let p = el?.closest(PARTS) ?? null; p; p = p.parentElement?.closest(PARTS) ?? null) yield p
}

/** What the person did in this dialog or question so far. */
export const actOn = (part: Element | null | undefined): Acts => (part && acts.get(part)) || { typed: false, acted: false }

export const isTextField = (el: Element | null): boolean => Boolean(el?.matches(TEXT))

/** Milliseconds since the last key the person pressed; Infinity before the first. */
export const sinceKey = (): number => performance.now() - keyAt

/** The person works with the keys now, in a terminal, a remote desktop, a form. `agent`: the shown tab is an agent's. */
export function typingElsewhere(agent: boolean): boolean {
  if (!last) return false
  const where = last.on === 'desktop' ? 'terminal' : last.on === 'terminal' && agent ? 'agent' : last.on
  const k: LastKey = { idle: performance.now() - last.at, enter: last.enter, where }
  return stillTyping(k)
}

const remoteOf = (el: Element) => (el.closest('.xterm') ? 'terminal' : el.closest(REMOTE) ? 'desktop' : null)

/** A button was pressed. In a form it may only add a row or show a value, and the person types on after it: the keyboard is
 *  theirs for a short pause more. Whether it sends the form, the form says itself (`submit`). */
function pressed(button: Element): void {
  last = last && button.closest('form') ? { at: performance.now(), enter: false, on: 'button' } : null
}

/** A click: into a terminal, a desktop or a field it is work there, as a key is; beside them it says nothing. */
function onPointerDown(e: PointerEvent): void {
  const el = elementOf(e)
  const button = el?.closest(PRESSES)
  if (el?.closest('[data-question], [data-hold]')) last = null
  else if (el && (remoteOf(el) || isTextField(el))) last = { at: performance.now(), enter: false, on: remoteOf(el) ?? 'field' }
  else if (button) pressed(button)
  // The button that is clicked may leave with its dialog before the click event arrives elsewhere.
  onClick(e)
}

/** The place a key press belongs to: a dialog, a terminal, a desktop, or the rest of the page. */
const placeOf = (el: Element | null): Element => el?.closest(`dialog, ${REMOTE}`) ?? document.body

function onKeyDown(e: KeyboardEvent): void {
  if (!e.isTrusted || MODIFIERS.has(e.key)) return
  const el = elementOf(e)
  if (e.repeat) {
    // Tab and the arrows move the keyboard: their repeats follow it. The others belong to where they began.
    if (held?.code === e.code && !/^(Tab|Arrow|Page|Home|End)/.test(e.key) && placeOf(el) !== held.part) {
      e.preventDefault()
      e.stopImmediatePropagation()
    }
    // One press answers once: a form or a button is not sent again while Enter is held.
    if (e.key === 'Enter' && el?.closest('dialog, [data-question]') && !el.matches('textarea')) e.preventDefault()
    return
  }
  held = { code: e.code, part: placeOf(el) }
  keyAt = performance.now()
  // Keys in a question are the person's answer, not work a question could interrupt.
  const answering = el?.closest('[data-question], [data-hold]')
  const button = e.key === 'Enter' || e.key === ' ' ? el?.closest(PRESSES) : null
  if (!el || answering) last = null
  else if (button) pressed(button)
  // Enter in a field is a key like any other: it may begin a new line. When it sends the form, `submit` follows at once.
  else last = { at: keyAt, enter: e.key === 'Enter', on: remoteOf(el) ?? 'field' }
  // Enter answers, Escape gives up, and a shortcut of the window (Ctrl+Shift+a letter, Ctrl+Page) leaves for elsewhere.
  const leaves = e.key === 'Enter' || e.key === 'Escape' || (e.ctrlKey && ((e.shiftKey && !e.altKey) || e.key.startsWith('Page')))
  if (leaves) for (const p of partsOf(el)) note(p, { acted: true })
  // Typing that meets a button there: the person has not seen yet that it is no field.
  else if (e.key.length === 1 && e.key !== ' ' && !e.ctrlKey && !e.metaKey) for (const p of partsOf(el)) note(p, { typed: true, acted: false })
}

function onInput(e: Event): void {
  if (isTextField(elementOf(e))) for (const p of partsOf(elementOf(e))) note(p, { typed: true, acted: false })
}

function onClick(e: Event): void {
  const el = elementOf(e)
  // Where the keyboard was until now: a click beside it leaves it.
  for (const p of partsOf(document.activeElement)) if (!el || !p.contains(el)) note(p, { acted: true })
  if (el?.closest(PRESSES)) for (const p of partsOf(el)) note(p, { acted: true })
}

function onAct(e: Event): void {
  for (const p of partsOf(elementOf(e))) note(p, { acted: true })
}

/** Called once, as the page starts, before any other key listener. */
export function trackTyping(): void {
  const how = { capture: true, passive: true }
  window.addEventListener('keydown', onKeyDown, true)
  window.addEventListener('input', onInput, how)
  window.addEventListener('pointerdown', onPointerDown, how)
  window.addEventListener('click', onClick, how)
  window.addEventListener('submit', (e) => {
    // The form is sent: what comes next is the answer to it.
    last = null
    onAct(e)
  }, how)
  window.addEventListener('cancel', onAct, how)
}
