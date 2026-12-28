// One terminal in the window: an xterm.js view bound to one terminal of the bundled core through the Rust side.
import { FitAddon } from '@xterm/addon-fit'
import type { ISearchDecorationOptions } from '@xterm/addon-search'
import { Unicode11Addon } from '@xterm/addon-unicode11'
import { WebglAddon } from '@xterm/addon-webgl'
import { Terminal, type ITheme } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { markRaw, reactive } from 'vue'
import { TOKENS_CHANGED_EVENT } from './desktop-theme'
import { CopyGate, parseOsc52, writeClipboard } from './terminal-clipboard'
import { attachKittyKeyboard, encodeKey, type KeyFlagStacks } from './kitty-keyboard'
import { TerminalSearch } from './terminal-search'
import { closeByPerson } from './undelivered-closes'
import { cleanProgramTitle, rawProgramTitle } from './session-title'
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
  /** Why the control of the shown session could not be taken or given back (workspace.ts `setTerminalControl`). */
  problem: ApiError | null
}

/** Counters the self-test reads. */
export interface StreamStats {
  chunks: number
  bytes: number
  repaints: number
  lagged: number
}

/** `terminal_close` to a named core, as `undelivered-closes.ts` sends it. */
const closeTerminal = (id: string, core: string | null): Promise<void> => api.close(id, core)

/** The events that are the person's own hand in a terminal; `notePersonInput` takes only trusted ones. */
const PERSON_INPUT = ['keydown', 'mousedown', 'mouseup'] as const

const RESIZE_DEBOUNCE_MS = 80
/** How long after a key the cursor's move counts as the answer to it, and is followed. */
const FOLLOW_TYPING_MS = 1000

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

/**
 * The marks on the matches of a search (terminal-search.ts), from the page's tokens. The match worked with is the
 * terminal's selection, which xterm draws over any mark, and it has an edge as well: it is told apart without its colour.
 * Under forced colours the other matches are only framed.
 */
function matchColours(): ISearchDecorationOptions {
  const probe = document.createElement('span')
  probe.style.cssText = 'position:absolute;visibility:hidden;forced-color-adjust:none'
  document.body.append(probe)
  const read = (colour: string): string => {
    probe.style.color = colour
    return hex(getComputedStyle(probe).color) ?? '#808080'
  }
  // The overview colours are required by the addon and drawn nowhere: the terminal has no overview ruler.
  const colours = forcedColors.matches
    ? { matchBorder: read('CanvasText'), matchOverviewRuler: read('CanvasText'), activeMatchBorder: read('CanvasText'), activeMatchColorOverviewRuler: read('Highlight') }
    : { matchBackground: read('var(--term-match)'), matchOverviewRuler: read('var(--term-match)'), activeMatchBorder: read('var(--term-fg)'), activeMatchColorOverviewRuler: read('var(--term-fg)') }
  probe.remove()
  return colours
}

/** The terminal's font: the window's one monospace stack (styles/tokens.css). */
const monoStack = (): string => getComputedStyle(document.documentElement).getPropertyValue('--font-mono').trim() || 'monospace'

/** The bundled face of the stack is ready, or cannot be had: until then the browser draws, and measures, with the next one. */
let monoReady = false
let monoLoad: Promise<void> | null = null
function loadMono(): Promise<void> {
  monoLoad ??= Promise.all(['', 'bold '].map((weight) => document.fonts.load(`${weight}14px ${monoStack()}`)))
    .catch(() => [])
    .then(() => {
      monoReady = true
    })
  return monoLoad
}

/** The terminal's font size: the window's root size (it follows the system's text scale) times `--term-font-scale`. */
function fontSize(): number {
  const root = getComputedStyle(document.documentElement)
  const base = parseFloat(root.fontSize) || 16
  const scale = parseFloat(root.getPropertyValue('--term-font-scale')) || 0.875
  return Math.round(base * scale)
}

/**
 * How a terminal is drawn (job-7qhx.26). xterm's own renderer lets the browser lay a line out as text, and a cell of
 * this font is 8.4 pixels wide at 14 px: equal letters begin at different fractions of a pixel and get different edges,
 * which reads as missing antialiasing. The WebGL renderer draws every letter once and copies it to whole pixels, so
 * equal letters are equal. A terminal gets it when it is shown. An engine keeps a limited number of contexts (16) and
 * drops the oldest, so only the KEPT_CONTEXTS terminals shown last have one: changing between them costs nothing,
 * while a new context takes about a tenth of a second (WebKitGTK, 2026-12-16). Every other terminal goes back to
 * xterm's own renderer, which is idle in a hidden tab. That renderer is also the fallback where WebGL 2 is missing,
 * and when a context is lost (a driver reset, a change of graphics card): the terminal then goes on at once and gets a
 * new context the next time it is shown, at most MAX_LOSSES times.
 */
let webgl = true
const MAX_LOSSES = 3
const KEPT_CONTEXTS = 4
/** The terminals with a context, the one shown last first. */
const drawn: TerminalSession[] = []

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
  readonly state: SessionState = reactive({ status: 'starting', close: null, error: null, problem: null })
  readonly stats: StreamStats = { chunks: 0, bytes: 0, repaints: 0, lagged: 0 }
  /**
   * Whether the terminal is larger than its tab: one whose size is the session's (`fixedSize`) or is kept for now
   * (`sizeFrozen`) does not reflow, so its host scrolls (TerminalPanel.vue).
   */
  readonly extent = reactive({ overflows: false })
  /**
   * The title the program in the terminal gives it (OSC 0 or 2), cleaned (session-title.ts); '' until it sets one or
   * after it sets an empty one. It stays when the program ends, so an ended tab keeps the name it was known by. The
   * core's repaint carries the title, so a terminal attached again gets it back.
   */
  readonly program = reactive({ title: '', raw: '' })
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

  /** Whether the terminal may take the keyboard once it has started: not while it is shown beside the tab that is worked in. */
  mayFocus: () => boolean = () => true

  /** Hidden, and not drawn by xterm: it is fitted when it is shown again. */
  private asleep = false
  private wake: IntersectionObserver | null = null
  private subscription: number | null = null
  private acks = 0
  private ackBusy = false
  private pendingInput = ''
  private inputBusy = false
  /** A refit waits for the frame to settle; it sends the size at its end. */
  private fitTimer: number | undefined
  /** The size of a grid xterm resized by itself (a fit outside `scheduleFit`) is sent a moment later. */
  private sendTimer: number | undefined
  private typedAt = 0
  /** Whether the person's own input is recent enough for a program to replace the clipboard (OSC 52). */
  readonly copyGate = new CopyGate()
  /** The kitty keyboard flags the program asked for, mirrored from its output (kitty-keyboard.ts). */
  readonly keyFlags: KeyFlagStacks
  private lastSize = ''
  private observer: ResizeObserver | null = null
  private disposed = false
  /** The tab was closed by the person (see `dispose`). */
  private closedByPerson = true
  private visible = false
  private gl: WebglAddon | null = null
  private glLosses = 0
  private resolution: MediaQueryList | null = null
  // The window moved to a display of another scale: xterm draws again by itself, but a cell has another width.
  private readonly onResolution = () => {
    this.watchResolution()
    this.scheduleFit()
  }
  // A change of scheme, contrast or motion: read the tokens again (a frame later, once the styles are recomputed).
  private readonly onScheme = () => {
    requestAnimationFrame(() => {
      if (this.disposed) return
      this.term.options.theme = currentTheme()
      this.term.options.minimumContrastRatio = minimumContrast()
      this.term.options.cursorBlink = !reducedMotion.matches
      this.search.recolour()
    })
  }

  /** The search in this terminal and its bar (terminal-search.ts). */
  readonly search: TerminalSearch

  private readonly opener: Opener

  constructor(request: Omit<OpenRequest, 'cols' | 'rows'> | Opener = {}, core?: string | null) {
    this.core = core === undefined ? shownCore() : core
    this.opener = typeof request === 'function' ? request : (cols, rows) => api.open({ ...request, cols, rows })
    this.term = new Terminal({
      scrollback: 10000,
      fontSize: fontSize(),
      fontFamily: monoStack(),
      cursorBlink: !reducedMotion.matches,
      theme: currentTheme(),
      minimumContrastRatio: minimumContrast(),
      // The width tables of Unicode are a proposed interface of xterm.js.
      allowProposedApi: true,
    })
    this.term.loadAddon(this.fit)
    // xterm.js counts an emoji as one column (Unicode 6) and every shell as two, so an emoji in a prompt covered the letter
    // after it and the cursor stood one column off.
    this.term.loadAddon(new Unicode11Addon())
    this.term.unicode.activeVersion = '11'
    this.term.attachCustomKeyEventHandler((ev) => this.keyEvent(ev))
    this.term.onTitleChange((title) => {
      this.program.title = cleanProgramTitle(title)
      this.program.raw = rawProgramTitle(title)
    })
    // OSC 52, a program's copy to the clipboard. Always `true`: the sequence is ours, no other handler takes it.
    this.term.parser.registerOscHandler(52, (data) => {
      this.copyFromProgram(data)
      return true
    })
    this.keyFlags = attachKittyKeyboard(this.term)
    const session = this
    this.search = new TerminalSearch({
      term: this.term,
      get host() {
        return session.host
      },
      colours: matchColours,
      cellsAt: (col, row, cols) => {
        const cell = this.cell()
        return cell && new DOMRect(cell.screen.left + col * cell.w, cell.screen.top + row * cell.h, cols * cell.w, cell.h)
      },
      reveal: (col, row) => this.revealCell(col, row),
    })
    markRaw(this)
  }

  /** Shows the terminal in `host`, sizes it to the host, opens the terminal in the core at that size and starts the stream. */
  async start(host: HTMLElement): Promise<void> {
    this.host = host
    this.term.open(host)
    for (const type of PERSON_INPUT) host.addEventListener(type, this.notePersonInput, true)
    // The letters are drawn once: not before the bundled face is there.
    if (monoReady) this.chooseRenderer()
    else void loadMono().then(() => this.remeasure())
    this.fitNow()
    this.watchResolution()
    for (const q of WATCHED) q.addEventListener('change', this.onScheme)
    // The desktop theme (desktop-theme.ts) changed the colour roles: a new theme, the switch, or the theme taken back.
    window.addEventListener(TOKENS_CHANGED_EVENT, this.onScheme)
    this.observer = new ResizeObserver(() => this.scheduleFit())
    this.observer.observe(host)
    // xterm does not draw a hidden terminal, and it notices by an IntersectionObserver that it is shown again. Fitted before
    // that (a tab that is shown beside another one gets half its width), it scrolled by the height it had before and
    // stood at its first line. This observer is made after xterm's, so it is told after it.
    if (typeof IntersectionObserver === 'function') {
      this.wake = new IntersectionObserver((entries) => {
        this.asleep = !entries[entries.length - 1].isIntersecting
        if (!this.asleep) this.fitNow()
      })
      this.wake.observe(host)
    }
    try {
      await api.coreReady()
      if (this.disposed) return
      const opened = { cols: this.term.cols, rows: this.term.rows }
      const { id, size } = await this.opener(opened.cols, opened.rows)
      this.id = id
      if (size) {
        this.fixedSize = size
        this.term.resize(size.cols, size.rows)
      }
      // What the core has is the size the terminal was opened at (job-bu32). The grid may have been fitted again while
      // the core opened it (an agent's launch takes seconds), and nothing could be sent without the id: the refit below
      // sends the grid's size when it differs. Taking the grid's size here hid that difference, and the program kept
      // the older size, taller than the tab, until the next resize.
      this.lastSize = `${(size ?? opened).cols}x${(size ?? opened).rows}`
      this.scheduleFit()
      if (this.disposed) {
        // Closed while it opened: the close is the person's unless the page dropped the tab (`dispose`).
        if (this.closedByPerson) void closeByPerson(closeTerminal, id, this.core)
        else void api.close(id, this.core).catch(() => {})
        return
      }
      this.term.onData((d) => this.sendInput(d))
      this.term.onResize(() => this.scheduleResize())
      this.term.onCursorMove(() => {
        if (performance.now() - this.typedAt < FOLLOW_TYPING_MS) this.revealCursor()
      })
      const channel = new Channel<StreamMessage>()
      channel.onmessage = (m) => this.onMessage(m)
      const { subscription } = await api.subscribe(id, channel, this.core)
      this.subscription = subscription
      this.state.status = 'running'
      this.flushAcks()
      // Take the keyboard only when nothing else holds it: a password window or the approval panel may have opened
      // while the terminal was starting (an agent's start takes seconds), and a typed password must not land here.
      // `focus` and not `term.focus`: with a known host key the question of the tab's ssh can be there before this line.
      // The terminal is inert then, so it would not take the keyboard, and the question does not take it from the button
      // that opened the Connect form (job-g1m9).
      const holder = document.activeElement
      if (this.mayFocus() && !holder?.closest('dialog, [role=dialog], [data-testid=approvals-panel]')) this.focus()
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

  /** xterm keeps the cell size it measured first, and measures again only when the font's name changes. */
  private remeasure(): void {
    if (this.disposed) return
    this.term.options.fontFamily = 'monospace'
    this.term.options.fontFamily = monoStack()
    this.chooseRenderer()
    this.scheduleFit()
  }

  /** The tab is shown, or hidden (see `webgl`). */
  setVisible(visible: boolean): void {
    this.visible = visible
    this.chooseRenderer()
  }

  /** WebGL for a terminal that is shown, xterm's own renderer where it cannot be had (see `webgl`). */
  private chooseRenderer(): void {
    if (!this.host || this.disposed || !this.term.element) return
    if (this.visible && !this.gl && monoReady && webgl && this.glLosses < MAX_LOSSES) {
      let addon: WebglAddon | null = null
      try {
        addon = new WebglAddon()
        this.term.loadAddon(addon)
        this.gl = addon
        // The addon waits three seconds for the context to come back, with an empty screen: the fallback does not.
        const lost = () => {
          if (this.gl !== addon) return
          this.glLosses++
          this.dropWebgl()
          this.scheduleFit()
        }
        for (const c of this.term.element.querySelectorAll('canvas')) c.addEventListener('webglcontextlost', lost)
        addon.onContextLoss(lost)
      } catch {
        // No WebGL 2 here (no graphics driver, switched off): every terminal keeps xterm's renderer.
        webgl = false
        addon?.dispose()
      }
    }
    if (this.visible && this.gl) {
      if (drawn.includes(this)) drawn.splice(drawn.indexOf(this), 1)
      drawn.unshift(this)
      while (drawn.length > KEPT_CONTEXTS) drawn[drawn.length - 1].dropWebgl()
    }
    this.host.dataset.renderer = this.gl ? 'webgl' : 'dom'
  }

  private dropWebgl(): void {
    const addon = this.gl
    this.gl = null
    if (drawn.includes(this)) drawn.splice(drawn.indexOf(this), 1)
    const canvases = [...(this.term.element?.querySelectorAll('canvas') ?? [])]
    addon?.dispose()
    // The context and its memory go now, not when the engine collects the canvas.
    for (const c of canvases) c.getContext('webgl2')?.getExtension('WEBGL_lose_context')?.loseContext()
    if (this.host) this.host.dataset.renderer = 'dom'
  }

  private watchResolution(): void {
    this.resolution?.removeEventListener('change', this.onResolution)
    this.resolution = window.matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`)
    this.resolution.addEventListener('change', this.onResolution)
  }

  /** Fits to the host when it is visible (a hidden tab has no size). */
  fitNow(): void {
    const h = this.host
    if (this.asleep || this.fixedSize || this.sizeFrozen() || !h || h.clientWidth < 20 || h.clientHeight < 20) return
    this.fit.fit()
  }

  // ---- a terminal larger than its tab

  private measure(): void {
    const h = this.host
    if (!h || h.clientWidth < 20) return
    this.extent.overflows = Boolean(this.fixedSize || this.sizeFrozen()) && (h.scrollWidth > h.clientWidth + 1 || h.scrollHeight > h.clientHeight + 1)
  }

  /** The size of one cell in pixels, from the drawn grid. */
  private cell(): { w: number; h: number; screen: DOMRect } | null {
    const screen = this.host?.querySelector('.xterm-screen')?.getBoundingClientRect()
    return screen?.width ? { w: screen.width / this.term.cols, h: screen.height / this.term.rows, screen } : null
  }

  /**
   * Scrolls the host by a plain arrow, Page Up or Down, Home or End (the start and the end of the lines); false when
   * the key is none of them or the terminal fits its tab that way.
   */
  scrollByKey(ev: KeyboardEvent): boolean {
    const h = this.host
    const cell = this.cell()
    if (!h || !cell || !this.extent.overflows || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.metaKey) return false
    const page = Math.max(cell.h, h.clientHeight - 2 * cell.h)
    const steps: Record<string, [number, number]> = {
      ArrowLeft: [-8 * cell.w, 0],
      ArrowRight: [8 * cell.w, 0],
      ArrowUp: [0, -3 * cell.h],
      ArrowDown: [0, 3 * cell.h],
      PageUp: [0, -page],
      PageDown: [0, page],
      Home: [-h.scrollWidth, 0],
      End: [h.scrollWidth, 0],
    }
    const step = steps[ev.key]
    if (!step) return false
    if (step[0] ? h.scrollWidth <= h.clientWidth + 1 : h.scrollHeight <= h.clientHeight + 1) return false
    h.scrollBy({ left: step[0], top: step[1], behavior: 'instant' })
    return true
  }

  /** Brings the cursor into the visible part, with a few cells around it: what the person types stays in view. */
  private revealCursor(): void {
    this.revealCell(this.term.buffer.active.cursorX, this.term.buffer.active.cursorY)
  }

  /** Brings a cell into the visible part; `row` counts from the first line in view. */
  private revealCell(col: number, row: number): void {
    const h = this.host
    const cell = this.cell()
    if (!h || !cell || !this.extent.overflows) return
    const view = h.getBoundingClientRect()
    const x = cell.screen.left - view.left + col * cell.w
    const y = cell.screen.top - view.top + row * cell.h
    const by = (at: number, size: number, room: number, margin: number) => (at < margin ? at - margin : at + size + margin > room ? at + size + margin - room : 0)
    h.scrollBy({ left: by(x, cell.w, h.clientWidth, 4 * cell.w), top: by(y, cell.h, h.clientHeight, cell.h / 2), behavior: 'instant' })
  }

  /** Fits to the tab and sends the size again: the size is no longer frozen (`sizeFrozen`). */
  resumeFit(): void {
    this.scheduleFit()
  }

  /**
   * Ends the program (when it still runs), forgets the terminal and releases the view. `byPerson` is false when the page
   * drops the tab for another reason (the login ended, the workspace screen left): only the person's close is sent again
   * after a gap in the core's link (`undelivered-closes.ts`), since an agent's launch must not outlive the tab the person
   * closed (job-byxo).
   */
  async dispose(byPerson = true): Promise<void> {
    if (this.disposed) return
    this.disposed = true
    this.closedByPerson = byPerson
    for (const type of PERSON_INPUT) this.host?.removeEventListener(type, this.notePersonInput, true)
    window.clearTimeout(this.fitTimer)
    window.clearTimeout(this.sendTimer)
    this.observer?.disconnect()
    this.wake?.disconnect()
    for (const q of WATCHED) q.removeEventListener('change', this.onScheme)
    window.removeEventListener(TOKENS_CHANGED_EVENT, this.onScheme)
    this.resolution?.removeEventListener('change', this.onResolution)
    this.search.close()
    const id = this.id
    this.dropWebgl()
    this.term.dispose()
    if (!id) return
    if (byPerson) await closeByPerson(closeTerminal, id, this.core)
    else await api.close(id, this.core).catch(() => {})
  }

  /**
   * Releases the view and leaves the terminal in the core as it is: nothing is closed. For a tab the page made on a
   * terminal that is not its own to end (an agent's tab opened again that could not be shown, agent-reopen.ts). Called
   * once the start has finished; a start still running would close the terminal it opens (`start`).
   */
  async detach(): Promise<void> {
    this.id = null
    await this.dispose(false)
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
        this.copyGate.reset()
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
    this.typedAt = performance.now()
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

  /** Resolves once the text typed so far has gone to the terminal, or it is clear that it will not. */
  async sent(limitMs = 1500): Promise<void> {
    const end = performance.now() + limitMs
    while (this.inputBusy && performance.now() < end) await new Promise((r) => setTimeout(r, 10))
  }

  private scheduleFit(): void {
    window.clearTimeout(this.fitTimer)
    this.fitTimer = window.setTimeout(() => {
      if (this.disposed) return
      // The system's text scale changed: everything around the terminal grew or shrank, so its host did too.
      if (this.term.options.fontSize !== fontSize()) this.term.options.fontSize = fontSize()
      this.fitNow()
      this.measure()
      this.sendSize()
    }, RESIZE_DEBOUNCE_MS)
  }

  // Its own timer (job-bu32): with one timer for both, a grid resized while a refit waited cancelled that refit, and a
  // change of the text size it was to take.
  private scheduleResize(): void {
    window.clearTimeout(this.sendTimer)
    this.sendTimer = window.setTimeout(() => this.sendSize(), RESIZE_DEBOUNCE_MS)
  }

  private sendSize(): void {
    const size = `${this.term.cols}x${this.term.rows}`
    if (!this.id || this.fixedSize || this.sizeFrozen() || size === this.lastSize || this.disposed) return
    this.lastSize = size
    void api.resize(this.id, this.term.cols, this.term.rows, this.core).catch(() => {})
  }

  // ---- clipboard

  /** A key or mouse button of the person in this terminal. A script's synthetic event (`isTrusted` false) is not one. */
  private readonly notePersonInput = (ev: Event): void => {
    if (ev.isTrusted) this.copyGate.noteInput(performance.now())
  }

  /**
   * A program's copy (OSC 52, see terminal-clipboard.ts). Only a write is honoured; a query is dropped without an answer.
   * No message follows: the program says that it copied. Nothing about the text is logged.
   */
  private copyFromProgram(data: string): void {
    if (this.disposed) return
    const focused = document.hasFocus() && !!this.host?.contains(document.activeElement)
    if (!this.copyGate.accepts(performance.now(), focused)) return
    const copy = parseOsc52(data)
    if (copy.kind === 'write') void writeClipboard(copy.text).catch(() => {})
  }

  private keyEvent(ev: KeyboardEvent): boolean {
    // Keys that are not sent anyway (a session that agents use) scroll a terminal larger than its tab.
    if (ev.type === 'keydown' && this.term.options.disableStdin && this.scrollByKey(ev)) {
      ev.preventDefault()
      return false
    }
    if (ev.type !== 'keydown') return true
    const ctrlShift = ev.ctrlKey && ev.shiftKey
    if (ctrlShift && ev.code === 'KeyC') {
      const text = this.term.getSelection()
      // Through the window process like a program's copy: a web view writes its clipboard only within a user gesture and
      // some of them not at all from a custom scheme; the web API stays as the fallback (the page in a browser preview).
      if (text) void writeClipboard(text).catch(() => navigator.clipboard.writeText(text).catch(() => {}))
      return false
    }
    // Ctrl+Shift+V: leave the key to the browser, whose paste event xterm turns into (bracketed) input.
    if (ctrlShift && ev.code === 'KeyV') return false
    return this.kittyKey(ev)
  }

  /**
   * A key in the kitty keyboard protocol's encoding, when the program asked for it (kitty-keyboard.ts); true leaves
   * the key to xterm. The key's default action is cancelled, so neither a keypress nor the text field's input follows.
   */
  private kittyKey(ev: KeyboardEvent): boolean {
    if (this.term.options.disableStdin) return true
    const seq = encodeKey(ev, this.keyFlags.current(this.term.buffer.active.type === 'alternate'))
    if (seq === null) return true
    ev.preventDefault()
    this.term.input(seq, true)
    return false
  }
}
