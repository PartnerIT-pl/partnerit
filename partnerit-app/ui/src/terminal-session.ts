// One terminal in the window: an xterm.js view bound to one terminal of the bundled core through the Rust side.
import { FitAddon } from '@xterm/addon-fit'
import { Terminal, type ITheme } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { markRaw, reactive } from 'vue'
import { TOKENS_CHANGED_EVENT } from './desktop-theme'
import { api, asApiError, Channel, shownCore, type ApiError, type OpenRequest, type StreamMessage } from './api'

export interface CloseInfo {
  reason: string
  exit_code: number | null
  signal: number | null
}

export interface SessionState {
  status: 'starting' | 'running' | 'ended' | 'error'
  close: CloseInfo | null
  error: ApiError | null
}

/** Counters the self-test reads. */
export interface StreamStats {
  chunks: number
  bytes: number
  repaints: number
  lagged: number
}

const RESIZE_DEBOUNCE_MS = 80
const MONO = 'ui-monospace, "DejaVu Sans Mono", "Liberation Mono", Menlo, Consolas, monospace'

/** The terminal's colours, by xterm's name, and the token that holds each (styles/tokens.css). */
const THEME_TOKENS: [keyof ITheme, string][] = [
  ['background', '--term-bg'],
  ['foreground', '--term-fg'],
  ['cursor', '--term-cursor'],
  ['cursorAccent', '--term-bg'],
  ['selectionBackground', '--term-selection'],
  ...(['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white', 'brightBlack', 'brightRed', 'brightGreen', 'brightYellow', 'brightBlue', 'brightMagenta', 'brightCyan', 'brightWhite'] as const).map(
    (name, i) => [name, `--term-${i}`] as [keyof ITheme, string],
  ),
]

const hex = (rgb: string): string | null => {
  const m = rgb.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/)
  return m ? `#${m.slice(1, 4).map((x) => Number(x).toString(16).padStart(2, '0')).join('')}` : null
}

const forcedColors = window.matchMedia('(forced-colors: active)')

/** Relative luminance of a `#rrggbb` colour (WCAG). */
function luminance(colour: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(colour.slice(i, i + 2), 16) / 255
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

/**
 * The theme from the page's tokens, so the terminal follows the light or dark scheme, and the desktop theme when the
 * window follows one (desktop-theme.ts sets the same tokens), with the rest of the window. Each
 * token is resolved through a probe element, which works whether the tokens use `light-dark()` or the media-query
 * fallback.
 *
 * Under forced colours (Windows contrast themes) the terminal keeps its own colours, because the colours of terminal
 * output carry meaning (style.css sets `forced-color-adjust: none` on it): its background and text are the system's
 * `Canvas` and `CanvasText`, the selection is `Highlight`, and the sixteen ANSI colours are the light or the dark set,
 * whichever is readable on that background.
 */
function currentTheme(): ITheme {
  const probe = document.createElement('span')
  probe.style.cssText = 'position:absolute;visibility:hidden;forced-color-adjust:none'
  document.body.append(probe)
  const read = (colour: string): string | null => {
    probe.style.color = ''
    probe.style.color = colour
    return hex(getComputedStyle(probe).color)
  }
  const theme: Record<string, string> = {}
  const canvas = forcedColors.matches ? read('Canvas') : null
  if (canvas) {
    const set = luminance(canvas) < 0.4 ? 'd' : 'l'
    const system: [keyof ITheme, string][] = [
      ['background', 'Canvas'],
      ['foreground', 'CanvasText'],
      ['cursor', 'CanvasText'],
      ['cursorAccent', 'Canvas'],
      ['selectionBackground', 'Highlight'],
      ['selectionForeground', 'HighlightText'],
    ]
    for (const [name, colour] of system) {
      const value = read(colour)
      if (value) theme[name] = value
    }
    for (const [name, token] of THEME_TOKENS.slice(5)) {
      const value = read(`var(${token}-${set})`)
      if (value) theme[name] = value
    }
  } else {
    for (const [name, token] of THEME_TOKENS) {
      const value = read(`var(${token})`)
      if (value) theme[name] = value
    }
    // The terminal's own scrollbar: the control boundary's colour, translucent at rest and firmer under the pointer,
    // so it follows the scheme and a desktop theme instead of xterm's fixed grey.
    const thumb = read('var(--border-strong)')
    if (thumb) {
      theme.scrollbarSliderBackground = `${thumb}80`
      theme.scrollbarSliderHoverBackground = `${thumb}b3`
      theme.scrollbarSliderActiveBackground = `${thumb}e6`
    }
  }
  probe.remove()
  return theme as ITheme
}

/** The terminal's font size: the window's root size (it follows the system's text scale) times `--term-font-scale`. */
function fontSize(): number {
  const root = getComputedStyle(document.documentElement)
  const base = parseFloat(root.fontSize) || 16
  const scale = parseFloat(root.getPropertyValue('--term-font-scale')) || 0.875
  return Math.round(base * scale)
}

const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)')
const moreContrast = window.matchMedia('(prefers-contrast: more)')

/**
 * The least contrast xterm lets a foreground have against the cell's background (job-ze1). Programs, the agent CLIs
 * above all, print 24-bit colours chosen for some other background: a green that reads on a dark terminal is 3.3:1
 * on the light one. xterm lifts (or darkens) any such colour until it reaches this ratio, at paint time, so the
 * output keeps its hue and reads in both schemes. 4.5:1 is the text minimum (WCAG 1.4.3), which the sixteen palette
 * colours already meet, so only the palette's black and white forms, which programs use for dim text, and foreign
 * colours move; dim text is held to half the ratio by xterm itself. A contrast theme (forced colours) or a request for
 * more contrast gets 7:1 (WCAG 1.4.6): there the 24-bit colours are not replaced by system colours, since the
 * terminal keeps its own colours, so this is what makes them follow the user's choice.
 */
const minimumContrast = (): number => (forcedColors.matches || moreContrast.matches ? 7 : 4.5)

/**
 * Opens the terminal in the core at the view's size and returns its id (a shell by default; an agent's launch). The
 * view of an SSH session returns the size the session's terminal has: the view keeps exactly that size.
 */
export type Opener = (cols: number, rows: number) => Promise<{ id: string; size?: { cols: number; rows: number } }>

const WATCHED = ['(prefers-color-scheme: dark)', '(forced-colors: active)', '(prefers-contrast: more)'].map((q) => window.matchMedia(q))
WATCHED.push(reducedMotion)

export class TerminalSession {
  readonly term: Terminal
  readonly fit = new FitAddon()
  readonly state: SessionState = reactive({ status: 'starting', close: null, error: null })
  readonly stats: StreamStats = { chunks: 0, bytes: 0, repaints: 0, lagged: 0 }
  /** The core's address of the terminal, once it is open. */
  id: string | null = null
  /** The core the terminal is opened on (its id on the list of cores): the active core when the tab was made, unless
   *  the tab names another (a person's session opened through another core). */
  readonly core: string | null
  host: HTMLElement | null = null
  /** Set for the view of an SSH session: the view has the session's size and never resizes it. */
  fixedSize: { cols: number; rows: number } | null = null
  /**
   * Whether typed text is sent at all (the display side of the read-only view of an SSH session; Rust refuses it
   * as well, `terminal_input`).
   */
  inputAllowed: () => boolean = () => true
  /**
   * Whether the terminal keeps its size for now: a person's own session handed to an agent, whose size the core keeps
   * frozen while the agent works in it (job-w646.3). The grid is not fitted to the tab and no size is sent meanwhile;
   * `resumeFit` fits it again once the session is back with the person.
   */
  sizeFrozen: () => boolean = () => false

  private subscription: number | null = null
  private acks = 0
  private ackBusy = false
  private pendingInput = ''
  private inputBusy = false
  private resizeTimer: number | undefined
  private lastSize = ''
  private observer: ResizeObserver | null = null
  private disposed = false
  // A change of scheme, contrast or motion: read the tokens again (a frame later, once the styles are recomputed).
  private readonly onScheme = () => {
    requestAnimationFrame(() => {
      if (this.disposed) return
      this.term.options.theme = currentTheme()
      this.term.options.minimumContrastRatio = minimumContrast()
      this.term.options.cursorBlink = !reducedMotion.matches
    })
  }

  private readonly opener: Opener

  constructor(request: Omit<OpenRequest, 'cols' | 'rows'> | Opener = {}, core?: string | null) {
    this.core = core === undefined ? shownCore() : core
    this.opener = typeof request === 'function' ? request : (cols, rows) => api.open({ ...request, cols, rows })
    this.term = new Terminal({
      scrollback: 10000,
      fontSize: fontSize(),
      fontFamily: MONO,
      cursorBlink: !reducedMotion.matches,
      theme: currentTheme(),
      minimumContrastRatio: minimumContrast(),
    })
    this.term.loadAddon(this.fit)
    this.term.attachCustomKeyEventHandler((ev) => this.keyEvent(ev))
    markRaw(this)
  }

  /** Shows the terminal in `host`, sizes it to the host, opens the terminal in the core at that size and starts the stream. */
  async start(host: HTMLElement): Promise<void> {
    this.host = host
    this.term.open(host)
    this.fitNow()
    for (const q of WATCHED) q.addEventListener('change', this.onScheme)
    // The desktop theme (desktop-theme.ts) changed the colour roles: a new theme, the switch, or the theme taken back.
    window.addEventListener(TOKENS_CHANGED_EVENT, this.onScheme)
    this.observer = new ResizeObserver(() => this.scheduleFit())
    this.observer.observe(host)
    try {
      await api.coreReady()
      if (this.disposed) return
      const { id, size } = await this.opener(this.term.cols, this.term.rows)
      this.id = id
      if (size) {
        this.fixedSize = size
        this.term.resize(size.cols, size.rows)
      }
      this.lastSize = `${this.term.cols}x${this.term.rows}`
      if (this.disposed) {
        void api.close(id, this.core).catch(() => {})
        return
      }
      this.term.onData((d) => this.sendInput(d))
      this.term.onResize(() => this.scheduleResize())
      const channel = new Channel<StreamMessage>()
      channel.onmessage = (m) => this.onMessage(m)
      const { subscription } = await api.subscribe(id, channel, this.core)
      this.subscription = subscription
      this.state.status = 'running'
      this.flushAcks()
      // Take the keyboard only when nothing else holds it: a password window or the approval panel may have opened
      // while the terminal was starting (an agent's start takes seconds), and a typed password must not land here.
      const holder = document.activeElement
      if (!holder?.closest('dialog, [role=dialog], [data-testid=approvals-panel]')) this.term.focus()
    } catch (e) {
      this.state.status = 'error'
      this.state.error = asApiError(e)
    }
  }

  /**
   * Set while a question of the tab's ssh is shown over the terminal (TabQuestion.vue): what would give the keyboard to
   * the terminal gives it to the question instead, since the terminal waits for that answer.
   */
  keyboardTo: (() => HTMLElement | null) | null = null

  focus(): void {
    const question = this.keyboardTo?.()
    if (question) question.focus()
    else this.term.focus()
  }

  /** Fits to the host when it is visible (a hidden tab has no size). */
  fitNow(): void {
    const h = this.host
    if (this.fixedSize || this.sizeFrozen() || !h || h.clientWidth < 20 || h.clientHeight < 20) return
    this.fit.fit()
  }

  /** Fits to the tab and sends the size again: the size is no longer frozen (`sizeFrozen`). */
  resumeFit(): void {
    this.scheduleFit()
  }

  /** Ends the program (when it still runs), forgets the terminal and releases the view. */
  async dispose(): Promise<void> {
    if (this.disposed) return
    this.disposed = true
    window.clearTimeout(this.resizeTimer)
    this.observer?.disconnect()
    for (const q of WATCHED) q.removeEventListener('change', this.onScheme)
    window.removeEventListener(TOKENS_CHANGED_EVENT, this.onScheme)
    const id = this.id
    this.term.dispose()
    if (id) await api.close(id, this.core).catch(() => {})
  }

  // ---- bytes from Rust

  private onMessage(m: StreamMessage): void {
    if (m instanceof ArrayBuffer) {
      this.stats.chunks++
      this.stats.bytes += m.byteLength
      // Acknowledge when xterm has taken the bytes: this is the back-pressure of the stream.
      this.term.write(new Uint8Array(m), () => {
        this.acks++
        this.flushAcks()
      })
      return
    }
    switch (m.type) {
      case 'repaint':
        // A complete screen follows. Full reset (RIS) through the write queue, so it stays in order with the bytes.
        this.stats.repaints++
        this.term.write('\x1bc')
        break
      case 'lagged':
        this.stats.lagged++
        break
      case 'closed': {
        const info: CloseInfo = { reason: m.reason, exit_code: m.exit_code, signal: m.signal }
        this.term.write('', () => {
          this.state.close = info
          this.state.status = 'ended'
        })
        break
      }
    }
  }

  /** At most one acknowledgement call at a time; the counts that arrive meanwhile are sent together. */
  private flushAcks(): void {
    if (this.ackBusy || this.acks === 0 || this.subscription === null || !this.id || this.disposed) return
    const n = this.acks
    this.acks = 0
    this.ackBusy = true
    api
      .ack(this.id, this.subscription, n)
      .catch(() => {})
      .finally(() => {
        this.ackBusy = false
        this.flushAcks()
      })
  }

  // ---- keystrokes and size to Rust

  /** Input calls go one at a time, in order; text typed meanwhile is joined into the next call. */
  private sendInput(data: string): void {
    if (!this.inputAllowed()) return
    this.pendingInput += data
    if (this.inputBusy) return
    this.inputBusy = true
    void (async () => {
      try {
        while (this.pendingInput && this.id && !this.disposed) {
          const d = this.pendingInput
          this.pendingInput = ''
          await api.input(this.id, d, this.core).catch(() => {})
        }
      } finally {
        this.inputBusy = false
      }
    })()
  }

  private scheduleFit(): void {
    window.clearTimeout(this.resizeTimer)
    this.resizeTimer = window.setTimeout(() => {
      this.fitNow()
      this.sendSize()
    }, RESIZE_DEBOUNCE_MS)
  }

  private scheduleResize(): void {
    window.clearTimeout(this.resizeTimer)
    this.resizeTimer = window.setTimeout(() => this.sendSize(), RESIZE_DEBOUNCE_MS)
  }

  private sendSize(): void {
    const size = `${this.term.cols}x${this.term.rows}`
    if (!this.id || this.fixedSize || this.sizeFrozen() || size === this.lastSize || this.disposed) return
    this.lastSize = size
    void api.resize(this.id, this.term.cols, this.term.rows, this.core).catch(() => {})
  }

  // ---- clipboard

  private keyEvent(ev: KeyboardEvent): boolean {
    if (ev.type !== 'keydown' || !ev.ctrlKey || !ev.shiftKey) return true
    if (ev.code === 'KeyC') {
      const text = this.term.getSelection()
      if (text) void navigator.clipboard.writeText(text).catch(() => {})
      return false
    }
    // Ctrl+Shift+V: leave the key to the browser, whose paste event xterm turns into (bracketed) input.
    return ev.code !== 'KeyV'
  }
}
