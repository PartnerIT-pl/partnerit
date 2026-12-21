// The kitty keyboard protocol in the window's terminals (https://sw.kovidgoyal.net/kitty/keyboard-protocol/).
//
// xterm.js 6.0 encodes keys the legacy way: Shift+Enter and Ctrl+Enter send the same CR as Enter, Alt+letter is ESC
// and the letter, Ctrl+I is Tab. A program that wants to tell them apart (Claude Code and the other agent CLIs) asks
// the terminal for the kitty protocol and, without an answer, falls back to bindings of its own (Shift+Alt+Enter for a
// new line, Ctrl+X Ctrl+S to send at once). With the protocol it gets its default keys.
//
// Who does what:
// * The core answers the query `CSI ? u` and keeps the stacks of flags of both screens (crates/pty/src/screen.rs,
//   `KeyFlags`). Only the core answers: a program sees one answer however many windows show the terminal, also when
//   none does, and the answer comes before the core's own answer to the `CSI c` a program sends after the query to
//   learn whether the query was understood. The core's paint pushes the stacks again, so a view attached later, or
//   drawn again after a lag, encodes keys as the program asked.
// * This file mirrors the stacks from the program's output as the terminal draws it (push, pop, set, the switch to the
//   alternate screen, a full reset) and encodes the keys while the flags ask for it. It never answers anything.
//
// Supported: flag 1, "disambiguate escape codes", the one the agent CLIs need. The other flags (2 event types, 4
// alternate keys, 8 all keys as escape codes, 16 associated text) are dropped when a program asks for them, on both
// sides, so the core's answer names exactly what the program gets. Under flag 1:
// * Escape is `CSI 27 u`, with modifiers `CSI 27 ; m u`;
// * Enter, Tab and Backspace send their legacy bytes without modifiers, and `CSI 13|9|127 ; m u` with any;
// * a text key with Ctrl or Alt (with or without Shift) is `CSI code ; m u`, `code` being the key's unshifted
//   character (Ctrl+C is `CSI 99 ; 5 u`, so a program that asked gets no SIGINT byte);
// * text, also with Shift alone, AltGr and a composition (dead keys, an input method), stays text;
// * the cursor and editing keys and F1-F12 keep xterm's encodings, which are already the protocol's `CSI 1 ; m X`
//   and `CSI n ; m ~` forms;
// * a key with the Meta (Super, Command) key is left to xterm and the browser, as today: on macOS those are the
//   system's and the window's shortcuts.
// Not covered: keypad keys are reported as the characters they type, not by the protocol's keypad numbers.
//
// The window's own keys stay the window's (keyboard.ts takes them in the capture phase, before xterm sees them; the
// Ctrl+Shift+C and V of a terminal are taken in terminal-session.ts before this encoder): they never reach a program.
import type { IDisposable } from '@xterm/xterm'

/** The flags this encoder implements; crates/pty/src/screen.rs `KEY_FLAGS_SUPPORTED` holds the same value. */
export const KEY_FLAGS_SUPPORTED = 1
/** Depth of each stack, as in kitty and in the core: a push onto a full stack drops the oldest entry. */
export const KEY_FLAGS_DEPTH = 8

/** One stack per screen, the same rules as the core's `KeyFlags`. */
export class KeyFlagStacks {
  readonly main: number[] = []
  readonly alternate: number[] = []

  private stack(alternate: boolean): number[] {
    return alternate ? this.alternate : this.main
  }

  /** The flags in force on a screen: the top entry, 0 when the stack is empty. */
  current(alternate: boolean): number {
    const s = this.stack(alternate)
    return s.length ? s[s.length - 1] : 0
  }

  push(alternate: boolean, flags: number): void {
    const s = this.stack(alternate)
    if (s.length === KEY_FLAGS_DEPTH) s.shift()
    s.push(flags & KEY_FLAGS_SUPPORTED)
  }

  /** `n` 0 (the parameter left out) pops one entry. */
  pop(alternate: boolean, n: number): void {
    const s = this.stack(alternate)
    s.splice(Math.max(0, s.length - Math.max(1, n)))
  }

  /** Mode 1 (or left out) replaces the flags in force, 2 adds to them, 3 removes from them. */
  set(alternate: boolean, flags: number, mode: number): void {
    const s = this.stack(alternate)
    if (!s.length) s.push(0)
    const q = flags & KEY_FLAGS_SUPPORTED
    const top = s.length - 1
    if (mode === 0 || mode === 1) s[top] = q
    else if (mode === 2) s[top] |= q
    else if (mode === 3) s[top] &= ~q
  }

  /** Entering the alternate screen starts its stack afresh, so a full-screen program that ended without popping does
   *  not leave the next one with its keys encoded. */
  enterAlternate(): void {
    this.alternate.length = 0
  }

  /** A full reset (`ESC c`, also the one the window writes before a repaint). */
  reset(): void {
    this.main.length = 0
    this.alternate.length = 0
  }
}

/** What the encoder reads of a key event (a `KeyboardEvent` has all of it). */
export interface KeyInput {
  key: string
  code: string
  ctrlKey: boolean
  altKey: boolean
  shiftKey: boolean
  metaKey: boolean
  isComposing?: boolean
  keyCode?: number
  getModifierState?: (key: string) => boolean
}

/** The unshifted character of a key that is not a letter, on the US layout, by its position: Shift+1 gives '!', the
 *  protocol wants '1' and the Shift in the modifiers. */
const UNSHIFTED: Record<string, string> = {
  Digit0: '0',
  Digit1: '1',
  Digit2: '2',
  Digit3: '3',
  Digit4: '4',
  Digit5: '5',
  Digit6: '6',
  Digit7: '7',
  Digit8: '8',
  Digit9: '9',
  Minus: '-',
  Equal: '=',
  BracketLeft: '[',
  BracketRight: ']',
  Backslash: '\\',
  Semicolon: ';',
  Quote: "'",
  Backquote: '`',
  Comma: ',',
  Period: '.',
  Slash: '/',
  IntlBackslash: '\\',
  Space: ' ',
}

const csiU = (code: number, mods: number): string => (mods === 1 ? `\x1b[${code}u` : `\x1b[${code};${mods}u`)

/** The character a text key stands for in the protocol, or null when the key is not a text key. */
function baseChar(ev: KeyInput): string | null {
  const chars = [...ev.key]
  if (chars.length !== 1) return null
  const ch = chars[0]
  if (!ev.shiftKey) return ch.toLowerCase()
  const lower = ch.toLowerCase()
  if (lower !== ch.toUpperCase()) return lower
  return UNSHIFTED[ev.code] ?? ch
}

/**
 * The bytes the protocol sends for a key, under the flags in force; null leaves the key to xterm (legacy bytes, text,
 * a composition), which is everything when no flag is set.
 */
export function encodeKey(ev: KeyInput, flags: number): string | null {
  if (!(flags & 1)) return null
  if (ev.isComposing || ev.keyCode === 229 || ev.metaKey) return null
  // AltGr types text (Polish letters among others); on Windows it arrives as Ctrl+Alt, handled below.
  if (ev.getModifierState?.('AltGraph')) return null
  const mods = 1 + (ev.shiftKey ? 1 : 0) + (ev.altKey ? 2 : 0) + (ev.ctrlKey ? 4 : 0)
  switch (ev.key) {
    case 'Escape':
      return csiU(27, mods)
    case 'Enter':
      return mods === 1 ? null : csiU(13, mods)
    case 'Tab':
      return mods === 1 ? null : csiU(9, mods)
    case 'Backspace':
      return mods === 1 ? null : csiU(127, mods)
  }
  if (!ev.ctrlKey && !ev.altKey) return null
  const ch = baseChar(ev)
  if (ch === null) return null
  const code = ch.codePointAt(0)!
  // Ctrl+Alt with a key that gave a character outside ASCII is AltGr on Windows: text, not a shortcut.
  if (ev.ctrlKey && ev.altKey && code > 0x7e) return null
  if (code < 0x20 || code === 0x7f) return null
  return csiU(code, mods)
}

/** What `attachKittyKeyboard` needs of an xterm.js `Terminal`. */
export interface KittyTerminal {
  parser: {
    registerCsiHandler(id: { prefix?: string; final: string }, callback: (params: (number | number[])[]) => boolean): IDisposable
    registerEscHandler(id: { final: string }, handler: () => boolean): IDisposable
  }
  buffer: { active: { type: string } }
}

const param = (params: (number | number[])[], i: number, fallback: number): number => {
  const v = params[i]
  return typeof v === 'number' ? v : fallback
}

/**
 * Mirrors the program's stacks from the output the terminal draws. The handlers run inside xterm's parser, in order
 * with the drawing, so the active screen is the one the sequence applies to. The parser's handlers go with the terminal.
 */
export function attachKittyKeyboard(term: KittyTerminal): KeyFlagStacks {
  const stacks = new KeyFlagStacks()
  const onAlternate = () => term.buffer.active.type === 'alternate'
  term.parser.registerCsiHandler({ prefix: '>', final: 'u' }, (p) => (stacks.push(onAlternate(), param(p, 0, 0)), true))
  term.parser.registerCsiHandler({ prefix: '<', final: 'u' }, (p) => (stacks.pop(onAlternate(), param(p, 0, 0)), true))
  term.parser.registerCsiHandler({ prefix: '=', final: 'u' }, (p) => (stacks.set(onAlternate(), param(p, 0, 0), param(p, 1, 1)), true))
  // The query is the core's to answer (see the top of this file); the core does not pass it on, and should one arrive
  // anyway it is taken here without an answer.
  term.parser.registerCsiHandler({ prefix: '?', final: 'u' }, () => true)
  // `false`: xterm still switches the screen and resets; these only follow it.
  term.parser.registerCsiHandler({ prefix: '?', final: 'h' }, (p) => {
    if (!onAlternate() && p.some((v) => v === 47 || v === 1047 || v === 1049)) stacks.enterAlternate()
    return false
  })
  term.parser.registerEscHandler({ final: 'c' }, () => (stacks.reset(), false))
  return stacks
}
