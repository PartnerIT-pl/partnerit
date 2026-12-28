// The search in one terminal (TerminalSearch.vue is its bar): what is looked for, where the match worked with is, and the
// marks drawn on the matches. xterm's search addon finds and marks; around it this module does four things it does not:
//   - a match stays in view while the program goes on writing (`hold`);
//   - the marks take the colours of the theme, also after it changes;
//   - a line wrapped over thousands of rows (a log in one line of JSON) is given to the addon in parts (`inParts`);
//   - the program that has the whole screen for itself (vim, less) is told apart: it keeps no history to search.
//
// What is searched for stays in this object. It is not stored, logged or sent to the core, and nothing here writes to the
// terminal. The search is by plain text: with a regular expression the addon counts matches that overlap (`\d+` finds five
// in "12345"), and an expression that backtracks would stop the page.
import { SearchAddon, type ISearchDecorationOptions } from '@xterm/addon-search'
import type { IBuffer, IBufferLine, IDisposable, IMarker, Terminal } from '@xterm/xterm'
import { reactive } from 'vue'

/** The most matches that are marked and counted. Every mark is an object xterm moves with each new line: with 10,000 of
 *  them output came ten times slower (measured 2026-12-28), with 1,000 the difference is not seen. */
export const MOST = 1000
/** A selection longer than this, or of several lines, is not what the person wants to look for. */
const PREFILL = 200

export interface SearchState {
  open: boolean
  text: string
  matchCase: boolean
  total: number
  /** The match worked with, counted from the oldest; 0 when it is not among those counted. */
  at: number
  /** The program has the whole screen for itself: only what is on it can be searched. */
  screenOnly: boolean
  /** The bar is at the bottom of the terminal, because the match is under its place at the top. */
  low: boolean
}

/** The page's side of a terminal that the search needs (terminal-session.ts). */
export interface SearchedTerminal {
  readonly term: Terminal
  readonly host: HTMLElement | null
  /** The matches' colours, read from the theme. */
  colours: () => ISearchDecorationOptions
  /** Where a stretch of a row is on the screen. */
  cellsAt: (col: number, row: number, cols: number) => DOMRect | null
  /** Scrolls the tab to it when the terminal is larger than its tab. */
  reveal: (col: number, row: number) => void
}

/**
 * The terminal as the addon sees it: a row that continues the one before may be shown as the start of a line, when no match
 * reaches over that edge. The addon reads a wrapped line again from its start for each of its rows, so one line of 400 KB
 * stopped the page for eight seconds; in parts it is read once, and what is found stays the same.
 *
 * The parts depend on the words, and the addon keeps the lines it has read from one search to the next, until the terminal
 * says that a line was written. `changed` says so as well: otherwise the parts for one word would be searched for another.
 */
function inParts(term: Terminal, query: () => { text: string; matchCase: boolean }): { term: Terminal; changed: () => void } {
  let starts: Set<number> | null = null
  const readers = new Set<() => void>()
  let key = ''
  const find = (buffer: IBuffer): Set<number> => {
    const { text, matchCase } = query()
    const now = `${buffer.type} ${term.cols} ${matchCase} ${text}`
    if (starts && key === now) return starts
    key = now
    starts = new Set()
    const same = (s: string) => (matchCase ? s : s.toLowerCase())
    const wanted = same(text)
    const reach = text.length - 1
    let before = ''
    for (let y = 0; y < buffer.length; y++) {
      const line = buffer.getLine(y)
      const row = line?.translateToString(false) ?? ''
      // A row that ends with a blank stays joined: the addon drops the blanks at the end of a line.
      if (line?.isWrapped && before && !/\s$/.test(before) && (reach < 1 || !same(before.slice(-reach) + row.slice(0, reach)).includes(wanted)) && row.length >= reach) starts.add(y)
      before = line?.isWrapped && row.length < reach ? before + row : row
    }
    return starts
  }
  const start = (l: IBufferLine): IBufferLine => ({ isWrapped: false, length: l.length, getCell: (x, cell) => l.getCell(x, cell), translateToString: (...how) => l.translateToString(...how) })
  const seen = (buffer: IBuffer) =>
    new Proxy(buffer, {
      get: (of, name) => {
        if (name === 'getLine') return (y: number) => {
          // Past the end of a full history xterm gives its first rows again (6.0.0), and the addon reads one row past the end:
          // it took the whole history for the rest of the last line.
          const l = y >= 0 && y < of.length ? of.getLine(y) : undefined
          // The first row of a full history can continue a line that is gone.
          return l?.isWrapped && (y === 0 || find(of).has(y)) ? start(l) : l
        }
        const value = Reflect.get(of, name, of)
        return typeof value === 'function' ? value.bind(of) : value
      },
    })
  return {
    term: new Proxy(term, {
      get: (of, name) => {
        if (name === 'buffer') return { active: seen(of.buffer.active) }
        if (name === 'onLineFeed') return (read: () => void): IDisposable => {
          const real = of.onLineFeed(read)
          readers.add(read)
          return { dispose: () => (real.dispose(), void readers.delete(read)) }
        }
        const value = Reflect.get(of, name, of)
        return typeof value === 'function' ? value.bind(of) : value
      },
    }),
    changed: () => {
      starts = null
      for (const read of [...readers]) read()
    },
  }
}

export class TerminalSearch {
  readonly state: SearchState = reactive({ open: false, text: '', matchCase: false, total: 0, at: 0, screenOnly: false, low: false })
  /** The bar's field, while the bar is shown. */
  field: (() => HTMLInputElement | null) | null = null

  private readonly of: SearchedTerminal
  private addon: SearchAddon | null = null
  private parts: ReturnType<typeof inParts> | null = null
  private watching: IDisposable[] = []
  /** Something was written since the matches were last marked. */
  private stale = false
  /** The match in view: its place in the history, and how far below the top of the view it is. */
  private held: { marker: IMarker; below: number } | null = null

  constructor(of: SearchedTerminal) {
    this.of = of
  }

  /** Opens the bar, or gives the keyboard back to it. A word selected in the terminal is what is looked for. */
  open(): void {
    const { term } = this.of
    const chosen = term.getSelection()
    const word = chosen.trim() && chosen.length <= PREFILL && !/[\r\n]/.test(chosen) ? chosen : ''
    if (!this.state.open) {
      this.watch()
      this.state.low = false
      this.state.text = word
      this.state.open = true
      if (word) this.find('here')
    }
    const field = this.field?.()
    field?.focus()
    field?.select()
  }

  /** The bar goes; the terminal stays where the search has brought it, with the last match selected. */
  close(): void {
    if (!this.state.open) return
    this.release()
    this.watching.splice(0).forEach((w) => w.dispose())
    this.of.host?.removeEventListener('wheel', this.release)
    this.of.host?.removeEventListener('mousedown', this.release)
    this.of.host?.removeEventListener('keydown', this.release)
    this.addon?.dispose()
    this.addon = null
    this.parts = null
    Object.assign(this.state, { open: false, text: '', total: 0, at: 0, low: false })
  }

  /** Other words: the newest match, as the person came from the end of the output. */
  look(text: string): void {
    this.state.text = text
    this.of.term.clearSelection()
    this.find('here')
  }

  setMatchCase(on: boolean): void {
    this.state.matchCase = on
    this.find('here')
  }

  /** `earlier` and `later` in the output; past the last one it goes on from the other end. */
  find(where: 'here' | 'earlier' | 'later'): void {
    const { addon, state } = this
    if (!addon) return
    this.release()
    // The addon marks again by itself once the output has paused; a program that writes all the time gives it no pause.
    if (this.stale || where === 'here') addon.clearDecorations()
    if (where === 'here') this.parts?.changed()
    this.stale = false
    if (!state.text) {
      state.total = state.at = 0
      return
    }
    const options = { caseSensitive: state.matchCase, incremental: where === 'here', decorations: this.of.colours() }
    const found = where === 'later' ? addon.findNext(state.text, options) : addon.findPrevious(state.text, options)
    if (!found) {
      state.total = state.at = 0
      return
    }
    this.hold()
  }

  /** The theme has other colours now. */
  recolour(): void {
    if (!this.state.open || !this.state.text) return
    this.stale = true
    this.find('here')
  }

  /** Moves what covers the match: the terminal scrolls, and where it cannot the bar goes to the other end. */
  uncover(bar: () => DOMRect | undefined): void {
    const { term } = this.of
    const at = term.getSelectionPosition()?.start
    if (!at) return
    const covered = () => {
      const b = bar()
      const m = this.of.cellsAt(at.x, at.y - term.buffer.active.viewportY, Math.max(1, Math.min(this.state.text.length, term.cols - at.x)))
      return Boolean(b && m && m.left < b.right && m.right > b.left && m.top < b.bottom && m.bottom > b.top)
    }
    if (!covered()) return
    term.scrollToLine(Math.max(0, at.y - Math.floor(term.rows / 2)))
    this.hold()
    if (covered()) this.state.low = !this.state.low
  }

  dispose(): void {
    this.close()
  }

  private watch(): void {
    const { term, host } = this.of
    this.parts = inParts(term, () => this.state)
    // One more than is said, so that "over 1000" is true.
    this.addon = new SearchAddon({ highlightLimit: MOST + 1 })
    this.addon.activate(this.parts.term)
    const alone = () => (this.state.screenOnly = term.buffer.active.type === 'alternate')
    alone()
    this.watching = [
      this.addon.onDidChangeResults(({ resultIndex, resultCount }) => {
        this.state.total = this.state.text ? resultCount : 0
        this.state.at = resultIndex + 1
      }),
      term.onWriteParsed(() => {
        this.parts?.changed()
        this.stale = true
        this.keep()
      }),
      term.onResize(() => {
        this.parts?.changed()
        this.stale = true
        this.release()
      }),
      term.buffer.onBufferChange(() => {
        this.parts?.changed()
        this.release()
        alone()
      }),
    ]
    // Whoever scrolls or works in the terminal decides what is in view.
    host?.addEventListener('wheel', this.release, { passive: true })
    host?.addEventListener('mousedown', this.release)
    host?.addEventListener('keydown', this.release)
  }

  private hold(): void {
    this.release()
    const { term } = this.of
    const at = term.getSelectionPosition()?.start
    if (!at) return
    this.of.reveal(at.x, at.y - term.buffer.active.viewportY)
    const buffer = term.buffer.active
    if (buffer.type === 'alternate') return
    const marker = term.registerMarker(at.y - buffer.baseY - buffer.cursorY)
    if (marker) this.held = { marker, below: at.y - buffer.viewportY }
  }

  /** New output has moved the view on: back to the match. */
  private keep(): void {
    const { held } = this
    if (!held || held.marker.isDisposed) return
    const { term } = this.of
    const top = Math.max(0, held.marker.line - held.below)
    if (term.buffer.active.viewportY !== top) term.scrollToLine(top)
  }

  private readonly release = (): void => {
    this.held?.marker.dispose()
    this.held = null
  }
}
