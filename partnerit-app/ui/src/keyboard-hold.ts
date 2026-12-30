// The keyboard after a question that went away by itself while it had the keyboard (its time ran out, the connection
// ended, another window answered): the person may be in the middle of a password. The keyboard goes to a small dialog of
// its own (KeyboardHold.vue), where keys do nothing, and never straight to a terminal or to the next question, which waits.
//
// How it ends, and why both ways: when something had been typed, or a key arrives meanwhile, only the person ends it
// (Escape or the button). A pause says little then: people stop in the middle of a password to look it up. When nothing
// had been typed and no key comes, it ends by itself after a short pause, so a question that nobody was answering costs
// nothing. The bar of a login whose Cancel had the keyboard goes by itself too, and rests in the same way (TerminalPanel.vue): an
// Enter meant for Cancel must not answer a menu of the server. A question the person answered or refused gives the keyboard back at once, as before.
import { nextTick, reactive } from 'vue'
import { HOLD_PAUSE_MS } from './question-rules'
import { modalClosed } from './notify'
import { focusActiveTerminal } from './workspace'

export const hold = reactive({
  active: false,
  /** Something was typed: only the person's act ends it. */
  typed: false,
  what: 'question' as 'question' | 'form' | 'login',
  /** It ends: a dialog that stepped aside is drawn again, so it can take the keyboard back. */
  ending: false,
})

let dialog: HTMLDialogElement | null = null
let back: Element | null = null
let timer = 0

export function registerHold(d: HTMLDialogElement | null): void {
  dialog = d
}

/** Takes the keyboard now, before the dialog that had it leaves the page. */
export function startHold(o: { typed: boolean; what: 'question' | 'form' | 'login'; back: Element | null }): void {
  if (!dialog || hold.active) return
  hold.active = true
  hold.typed = o.typed && o.what === 'question'
  hold.what = o.what
  back = o.back
  try {
    dialog.showModal()
  } catch {
    dialog.setAttribute('open', '')
  }
  dialog.querySelector<HTMLElement>('h2')?.focus()
  wait()
}

function wait(): void {
  window.clearTimeout(timer)
  if (!hold.typed) timer = window.setTimeout(endHold, HOLD_PAUSE_MS)
}

/** A key that does nothing here: the person is still typing. */
export function heldKey(): void {
  if (hold.what === 'question') hold.typed = true
  wait()
}

/** Gives the keyboard back to where it was before the question, or to the terminal. */
export async function endHold(): Promise<void> {
  if (!hold.active || hold.ending) return
  window.clearTimeout(timer)
  hold.ending = true
  if (dialog?.open) dialog.close()
  await nextTick()
  giveBack(back)
  back = null
  modalClosed()
  // Last: a question that waited opens now, over where the keyboard was.
  hold.active = false
  hold.ending = false
}

/** To the element the keyboard came from, when it can still take it; else to the terminal that is shown. The page's body is
 *  not a place to come back to: the dialog was opened while nothing had the keyboard. */
export function giveBack(to: Element | null): void {
  const usable = to instanceof HTMLElement && to !== document.body && to.isConnected && !to.closest('[inert], [hidden]') && to.getClientRects().length > 0
  if (usable) to.focus()
  else focusActiveTerminal()
}
