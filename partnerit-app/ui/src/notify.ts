// Notifications for things that happen while the user looks elsewhere (a held command, a new incident, a
// synchronisation problem): a visible toast and a screen-reader announcement. The announcement goes through two live
// regions that exist from the start (one polite, one assertive; App.vue renders them). While a modal dialog is open the
// rest of the page is inert and dimmed behind it: a toast that arrives then is not painted over the dialog, its time
// does not run, and its announcement waits, so nothing is missed while the user answers the dialog. A toast never
// takes the keyboard; what it says is also shown in the bar, so a toast that goes away loses nothing.
import { reactive } from 'vue'
import type { IconName } from './components/ui/Icon.vue'

export type Tone = 'info' | 'warning' | 'danger'
export type Politeness = 'polite' | 'assertive'

export interface Toast {
  id: number
  /** A toast with a key replaces the earlier one with the same key. */
  key?: string
  tone: Tone
  icon: IconName
  title: string
  text?: string
  /** The text is a command or another literal: shown in the monospace font. */
  code?: boolean
  /** Who and where it concerns, as one muted line. */
  from?: string
  /** The things the notification is about: a literal (a command) each, with a line of words where they differ. */
  items?: { code?: string; text?: string }[]
  /** "and n more", when not every thing is listed. */
  more?: string
  action?: { label: string; run: () => void; testid?: string }
  /** Milliseconds until it goes by itself; none: it stays until closed or withdrawn. */
  timeout?: number
  testid?: string
}

export const toasts = reactive<Toast[]>([])
export const live = reactive({ polite: '', assertive: '' })

let nextId = 0
const timers = new Map<number, number>()
let paused = false

function arm(t: Toast): void {
  if (!t.timeout || paused || timers.has(t.id) || modalOpen()) return
  timers.set(t.id, window.setTimeout(() => dismiss(t.id), t.timeout))
}

export function notify(t: Omit<Toast, 'id'>, politeness: Politeness = 'polite'): number {
  if (t.key) withdraw(t.key)
  const toast: Toast = { ...t, id: ++nextId }
  toasts.push(toast)
  arm(toast)
  announce([t.title, t.text, t.from, ...(t.items ?? []).flatMap((i) => [i.text, i.code]), t.more].filter(Boolean).join('. '), politeness)
  return toast.id
}

export function dismiss(id: number): void {
  window.clearTimeout(timers.get(id))
  timers.delete(id)
  const i = toasts.findIndex((t) => t.id === id)
  if (i >= 0) toasts.splice(i, 1)
}

/** Removes the toast with this key (its reason has gone, e.g. the hold was decided). */
export function withdraw(key: string): void {
  for (const t of toasts.filter((x) => x.key === key)) dismiss(t.id)
}

export function clearToasts(): void {
  for (const t of [...toasts]) dismiss(t.id)
}

/** Timers stop while the pointer or the keyboard is in the region (WCAG 2.2.1), and start again after. */
export function pauseTimers(on: boolean): void {
  if (on === paused) return
  paused = on
  if (on) {
    for (const id of timers.keys()) window.clearTimeout(timers.get(id))
    timers.clear()
  } else {
    for (const t of toasts) arm(t)
  }
}

// ---- announcements

const pending: { text: string; politeness: Politeness }[] = []

/** Whether a modal dialog covers the page: a toast is then not seen. */
export function modalOpen(): boolean {
  try {
    return document.querySelector('dialog:modal') !== null
  } catch {
    return document.querySelector('dialog[open]') !== null
  }
}

function speak(text: string, politeness: Politeness): void {
  // Clear first, so the same words said twice are announced twice.
  live[politeness] = ''
  window.setTimeout(() => {
    live[politeness] = text
  }, 60)
}

export function announce(text: string, politeness: Politeness = 'polite'): void {
  if (modalOpen()) {
    pending.push({ text, politeness })
    return
  }
  speak(text, politeness)
}

/** A modal dialog has closed: when it was the last one, what waited is announced and the toasts' time starts. The
 *  dialog says so itself (ModalDialog.vue): it leaves the document as it closes, so its `close` event, which fires
 *  later and on the removed element, never reaches a listener on the document. The wait lets a dialog that replaces
 *  it (the next question) open first. */
export function modalClosed(): void {
  window.setTimeout(() => {
    if (modalOpen()) return
    for (const p of pending.splice(0)) speak(p.text, p.politeness)
    for (const t of toasts) arm(t)
  }, 50)
}
