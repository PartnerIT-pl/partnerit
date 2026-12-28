// The terminals' clipboard writes: a program in a terminal copies text with OSC 52 (`ESC ] 52 ; c ; <base64> BEL`), which
// xterm.js ignores unless the page registers a handler (terminal-session.ts). This file decodes the sequence and decides
// whether it may write; the write itself goes through the window process (`clipboard_write_text`, src-tauri/src/
// clipboard.rs), because a web view writes its clipboard only inside a user gesture and the text arrives after a round
// trip to the core, often on another computer.
//
// WRITES only. A query (`?` in place of the text) is never answered: it would hand the person's clipboard to whatever
// prints into the terminal, a remote host included. The text is written to no log, record or event.
import { invoke } from '@tauri-apps/api/core'

/** The most text one copy may carry, in bytes of UTF-8 after decoding. A selection of the whole 10000-line scrollback fits. */
export const MAX_TEXT_BYTES = 1024 * 1024

/**
 * How long after the person's own key or mouse button in a terminal a program may still replace the clipboard. A copy
 * made on a selection arrives within a fraction of a second on this computer; the round trip to a jumphost over a slow
 * link, and a program that copies after a short delay, fit in a few seconds. Longer would let a program that waits for the
 * person to look away copy unnoticed.
 */
export const INPUT_WINDOW_MS = 5000

/** xterm.js drops an OSC payload over 10 million characters without telling anyone; our limit is far below it. */
const BASE64_MAX = Math.ceil(MAX_TEXT_BYTES / 3) * 4

export type Osc52 =
  | { kind: 'write'; text: string }
  /** Nothing to write: `query` (`?`), `selection` (not the clipboard), `empty`, `invalid` (base64 or UTF-8), `too_large`. */
  | { kind: 'ignore'; reason: 'query' | 'selection' | 'empty' | 'invalid' | 'too_large' }

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/
const decoder = new TextDecoder('utf-8', { fatal: true })

/** Reads the payload xterm.js hands to the OSC 52 handler: `<selections>;<base64>` (the number 52 is already cut off). */
export function parseOsc52(data: string): Osc52 {
  const cut = data.indexOf(';')
  if (cut < 0) return { kind: 'ignore', reason: 'invalid' }
  const selections = data.slice(0, cut)
  const payload = data.slice(cut + 1)
  // Empty, or one that names the clipboard or the primary or secondary selection (`c`, `p`, `s`); the cut buffers (`0`-`7`)
  // are not a clipboard. There is one clipboard here, so `p` and `s` write it too (a program that targets the primary
  // selection of X11 has no other place to go in this window).
  if (selections !== '' && !/[cps]/.test(selections)) return { kind: 'ignore', reason: 'selection' }
  if (payload === '?') return { kind: 'ignore', reason: 'query' }
  if (payload === '') return { kind: 'ignore', reason: 'empty' }
  if (payload.length > BASE64_MAX) return { kind: 'ignore', reason: 'too_large' }
  if (!BASE64.test(payload) || payload.replace(/=+$/, '').length % 4 === 1) return { kind: 'ignore', reason: 'invalid' }
  let binary: string
  try {
    binary = atob(payload)
  } catch {
    return { kind: 'ignore', reason: 'invalid' }
  }
  if (binary.length > MAX_TEXT_BYTES) return { kind: 'ignore', reason: 'too_large' }
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  let text: string
  try {
    text = decoder.decode(bytes)
  } catch {
    return { kind: 'ignore', reason: 'invalid' }
  }
  return text === '' ? { kind: 'ignore', reason: 'empty' } : { kind: 'write', text }
}

/**
 * Who may replace the clipboard: a terminal that has the keyboard, in a window that has it, within INPUT_WINDOW_MS of the
 * person's own key or mouse button in that terminal. Terminal output cannot make this true: the terminal's own replies
 * (`ESC [ 6 n` and the like) are not input, so the page notes only trusted key and mouse events (terminal-session.ts).
 */
export class CopyGate {
  private lastInput = Number.NEGATIVE_INFINITY

  noteInput(now: number): void {
    this.lastInput = now
  }

  /** Forgets the person's input: what the core replays when a tab is shown again must never copy. */
  reset(): void {
    this.lastInput = Number.NEGATIVE_INFINITY
  }

  accepts(now: number, focused: boolean): boolean {
    return focused && now >= this.lastInput && now - this.lastInput <= INPUT_WINDOW_MS
  }
}

/**
 * One write at a time: a text that comes while one is being written waits, and a later one takes its place, so however
 * many a program sends, the clipboard gets the last one and nothing queues up. The promise of a text that was replaced
 * settles without a write.
 */
export class LastWrite {
  private busy = false
  private next: { text: string; done: () => void; failed: (e: unknown) => void } | null = null
  private readonly send: (text: string) => Promise<void>

  constructor(send: (text: string) => Promise<void>) {
    this.send = send
  }

  write(text: string): Promise<void> {
    return new Promise((done, failed) => {
      this.next?.done()
      this.next = { text, done, failed }
      if (!this.busy) void this.run()
    })
  }

  private async run(): Promise<void> {
    this.busy = true
    while (this.next) {
      const { text, done, failed } = this.next
      this.next = null
      await this.send(text).then(done, failed)
    }
    this.busy = false
  }
}

const clipboard = new LastWrite((text) => invoke<void>('clipboard_write_text', { text }))

/**
 * Reads the text of this computer's clipboard for "Paste" in a terminal's menu, and for nothing else: only the person's click on
 * that entry may lead here, never what a terminal prints (a query above stays unanswered). The WebViews do not let a page
 * read the clipboard, so the window process does it; where it has no such command, the page's own way is tried.
 */
export function readClipboard(): Promise<string> {
  return invoke<string>('clipboard_read_text').catch(() => navigator.clipboard.readText())
}

/** Writes the clipboard of this computer through the window process. */
export function writeClipboard(text: string): Promise<void> {
  return clipboard.write(text)
}
