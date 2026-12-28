// One view of a remote desktop or of a web session's page in the window: a canvas fed by the Rust side
// (src-tauri/src/rdp_view.rs, vnc_view.rs and web_view.rs, one frame transport in desktop_view.rs). The three differ only
// in the commands' names, in one field of a key, and for the web in text input (a character a key press does not type
// plainly, such as AltGr's or a paste, goes as text).
//
// The stream: what changed as binary messages (a 16-byte header, then a picture of a rectangle, a copy inside the
// picture, or blocks of the view's cache; desktop-picture.ts draws them), and JSON messages for the desktop's size, the
// session's pointer and the end. Every message is acknowledged after it is drawn; the core keeps at most three updates
// unacknowledged and merges the changes meanwhile, so the drawing speed of the page sets the rate. When messages were
// lost the page asks the core for a key picture and draws nothing until it comes.
//
// A hidden view draws nothing (performance/efficient-background-processing: no rendering work off screen). It simply
// stops acknowledging: Rust then waits and merges, and when the view is shown again the waiting rectangles are drawn
// and the merged ones follow, so nothing piles up in the page.
// A web page's browser sends no picture of what it skipped meanwhile; the core asks it for the current page once the
// view has caught up (crates/web/src/view.rs, job-7vpp).
// The window itself can lose the picture on the screen (job-7328): WebKitGTK shows a canvas whose element was
// `display: none` without its picture when nothing was drawn into it between hiding and showing (a still desktop or
// page), although the canvas still holds it. So every show after a hide writes one pixel back (any drawing brings the
// whole picture back) and asks the core for a key picture, which redraws the whole canvas; a canvas whose 2D context
// was lost and restored asks for one too. Each such show is noted in the window's view log two seconds later
// (`view_shown_note`: kinds, numbers and flags only).
//
// The user's mouse, wheel and keyboard go to the session only while the user has control (the session is paused for
// the agents); the core drops them otherwise as well. They travel on the view's stream of the link, which has no
// answer, so a drop is not reported back; the input call fails only when the view is not open. What is typed is never
// kept or logged: it may be a password.
//
// The clipboard of a web session: a paste goes to the page as one input event, in order with the keys around it. When the
// person copied in the page (its own button, Ctrl+C), the core says so on the stream (`copied`), this file fetches the
// text and the window process writes it. The core decides what is the person's copy, one a press (crates/web/src/clipboard.rs);
// here it counts only shortly after the person's own press in this view, while the window has the keyboard, as in the terminals.
// The errors shown as `problem`: `clipboard_too_large` (`limit`, both ways) and `clipboard_unavailable` (the write failed).
// A copy that worked shows nothing, as in every other program and in the terminals: only a failure needs a word.
import { markRaw, reactive } from 'vue'
import { api, asApiError, Channel, installApi, shownCore, type ApiError, type DesktopEndCode, type RdpInput, type RdpViewMessage, type RdpViewOpened, type ViewShownNote } from './api'
import { coreRow, coreSupports } from './cores'
import { CanvasSurface, PictureDecoder } from './desktop-picture'
import { inputQueue, type InputQueue } from './input-queue'
import { CopyGate, MAX_TEXT_BYTES, writeClipboard } from './terminal-clipboard'

export interface DesktopState {
  status: 'starting' | 'running' | 'ended' | 'error'
  width: number
  height: number
  /** Where the session's pointer is, in desktop coordinates (the agent's or the server's last move). */
  pointer: { x: number; y: number; visible: boolean } | null
  /** Why the session ended (English text from the client library). */
  reason: string | null
  /** The stable code of the end, set with `reason` once the session has ended. */
  code: DesktopEndCode | null
  /** The view could not be opened. */
  error: ApiError | null
  /** The last refused action or input (shown above the desktop until the next action). */
  problem: ApiError | null
}

/** Counters the self-test reads. */
export interface DesktopStats {
  /** Binary messages received. */
  rects: number
  jpeg: number
  palette: number
  copy: number
  /** Blocks drawn from the cache. */
  refs: number
  bytes: number
  /** Messages that could not be drawn, and messages skipped while waiting for a key picture. */
  failed: number
  skipped: number
  keysAsked: number
  /** Key pictures received. */
  keys: number
  /** Input events sent (never their content). */
  sent: number
}

type Queued = Exclude<RdpViewMessage, { type: 'pointer' } | { type: 'copied' }>

/**
 * The keys of Microsoft's own Remote Desktop client for what the local system would catch: Ctrl+Alt+End is
 * Ctrl+Alt+Del, Alt+Home opens the Start menu, Alt+Page Up and Alt+Page Down switch programs. Administrators know
 * them, and they reach the session from any keyboard.
 */
function remoteCombo(e: KeyboardEvent): string | null {
  const only = (ctrl: boolean, alt: boolean) => e.ctrlKey === ctrl && e.altKey === alt && !e.shiftKey && !e.metaKey
  if (e.code === 'End' && only(true, true)) return 'ctrl+alt+Delete'
  if (e.code === 'Home' && only(false, true)) return 'ctrl+Escape'
  if (e.code === 'PageUp' && only(false, true)) return 'alt+Tab'
  if (e.code === 'PageDown' && only(false, true)) return 'alt+shift+Tab'
  return null
}

/**
 * The protocol of a desktop: the commands of its view. `install` is the window's own RDP connection of a core's
 * installation on Windows (core_install/view.rs, job-1q6w), shown while its UAC prompt waits: an RDP view whose name is
 * the plan's id and which has no core; the person always has control there.
 */
export type DesktopProtocol = 'rdp' | 'vnc' | 'web' | 'display' | 'install'
interface ViewCommands {
  open(name: string, onFrame: Channel<RdpViewMessage>, core: string | null): Promise<RdpViewOpened>
  ack(view: number, count: number, core: string | null): Promise<void>
  close(view: number, core: string | null, name: string): Promise<void>
  input(name: string, events: RdpInput[], core: string | null): Promise<number>
}
const VIEW: Record<DesktopProtocol, ViewCommands> = {
  rdp: { open: api.rdpViewOpen, ack: api.rdpViewAck, close: api.rdpViewClose, input: api.rdpViewInput },
  vnc: { open: api.vncViewOpen, ack: api.vncViewAck, close: api.vncViewClose, input: api.vncViewInput },
  web: { open: api.webViewOpen, ack: api.webViewAck, close: api.webViewClose, input: api.webViewInput },
  display: { open: api.displayViewOpen, ack: api.displayViewAck, close: api.displayViewClose, input: api.displayViewInput },
  install: {
    open: (plan, onFrame) => installApi.viewOpen(plan, onFrame),
    ack: (view, count) => installApi.viewAck(view, count),
    close: (view, _core, plan) => installApi.viewClose(plan, view),
    input: (plan, events) => installApi.viewInput(plan, events),
  },
}

/** The longest text of one `text` event of the web view (web_view.rs `MAX_TEXT`). */
const MAX_TEXT = 4096

/**
 * A key whose character the web view must get as text, not as a key: a printable character typed with AltGr (`ł` and
 * `@` on a Polish layout), which the browser would read as Ctrl+Alt with the plain key (web_view.rs, "The user's input").
 */
function altGraphText(e: KeyboardEvent): string | null {
  if ([...e.key].length !== 1) return null
  const altGraph = e.getModifierState?.('AltGraph') || (e.ctrlKey && e.altKey && !e.metaKey)
  return altGraph ? e.key : null
}

/**
 * Ctrl+V, Ctrl+Shift+V (the paste of terminals, also of those in a page) or Shift+Insert: the user pastes the window's
 * clipboard into the page (the browser's own clipboard is empty).
 */
const isPaste = (e: KeyboardEvent) =>
  (e.code === 'KeyV' && (e.ctrlKey || e.metaKey) && !e.altKey) || (e.code === 'Insert' && e.shiftKey && !e.ctrlKey && !e.altKey)

type Button = 'left' | 'middle' | 'right' | 'back' | 'forward'
const BUTTONS: Record<number, Button> = { 0: 'left', 1: 'middle', 2: 'right', 3: 'back', 4: 'forward' }

export class DesktopSession {
  readonly name: string
  readonly protocol: DesktopProtocol
  /** The core of the session (its id on the list of cores): the active core when the tab was made, unless named. */
  readonly core: string | null
  readonly state: DesktopState = reactive({ status: 'starting', width: 0, height: 0, pointer: null, reason: null, code: null, error: null, problem: null })
  readonly stats: DesktopStats = { rects: 0, jpeg: 0, palette: 0, copy: 0, refs: 0, bytes: 0, failed: 0, skipped: 0, keysAsked: 0, keys: 0, sent: 0 }
  canvas: HTMLCanvasElement | null = null
  /** Whether the user has control now (the session's row says it); input is dropped otherwise. */
  inputAllowed: () => boolean = () => false
  /** The tab shows something else in place of the picture (an RDP session's PowerShell): that takes the keyboard. */
  instead: (() => void) | null = null
  /** Called after the user's click was sent (the web view then asks whether a drop-down list opened). */
  onClick: (() => void) | null = null

  private view: number | null = null
  private surface: CanvasSurface | null = null
  private picture: PictureDecoder | null = null
  private visible = false
  /** When the view was hidden after having been shown (`performance.now()`), until it is shown again. */
  private hiddenAt: number | null = null
  /** Times the canvas's 2D context was lost since the view opened. */
  private contextLost = 0
  private noteTimer = 0
  /** The open or the show whose first picture is being timed (see `watchFirstPicture`). */
  private timing: { event: 'opened' | 'shown'; at: number; hiddenMs: number; keyAsked: boolean; queued: number; drawn: number; bytes: number; keys: number; first: number; key: number; keyBytes: number } | null = null
  private disposed = false
  private queue: Queued[] = []
  private drawing = false
  private acks = 0
  private ackBusy = false
  private readonly input: InputQueue<RdpInput>
  private moveTo: { x: number; y: number } | null = null
  private moveFrame = 0
  /** Keys and buttons the session has as pressed: released when the view loses the keyboard or the control. */
  private keys = new Map<string, string>()
  private buttons = new Set<Button>()
  /** Whether a copy in the page may replace the clipboard now. */
  readonly copyGate = new CopyGate()
  private readonly detach: (() => void)[] = []

  constructor(name: string, protocol: DesktopProtocol = 'rdp', core: string | null = shownCore()) {
    this.name = name
    this.protocol = protocol
    this.core = core
    this.input = inputQueue<RdpInput>({
      send: (batch) => VIEW[protocol].input(name, batch, core),
      stopped: () => this.disposed,
      sent: (n) => (this.stats.sent += n),
      failed: (e) => (this.state.problem = asApiError(e)),
    })
    markRaw(this)
  }

  /** Binds the canvas, opens the view in Rust and starts the stream. */
  async start(canvas: HTMLCanvasElement): Promise<void> {
    this.canvas = canvas
    const ctx = canvas.getContext('2d', { alpha: false })
    if (ctx) {
      this.surface = new CanvasSurface(ctx)
      this.picture = new PictureDecoder(this.surface, () => this.askKey())
    }
    this.listen(canvas)
    // A new view's first picture is a key picture: its time is noted too.
    this.watchFirstPicture('opened', 0, false)
    try {
      const channel = new Channel<RdpViewMessage>()
      channel.onmessage = (m) => this.onMessage(m)
      const opened = await VIEW[this.protocol].open(this.name, channel, this.core)
      if (this.disposed) {
        void VIEW[this.protocol].close(opened.view, this.core, this.name).catch(() => {})
        return
      }
      this.view = opened.view
      this.resize(opened.width, opened.height)
      if (this.state.status === 'starting') this.state.status = 'running'
      this.flushAcks()
    } catch (e) {
      this.state.status = 'error'
      this.state.error = asApiError(e)
    }
  }

  /** The panel is shown or hidden: a hidden view draws nothing and acknowledges nothing (see the head). */
  setVisible(visible: boolean): void {
    const was = this.visible
    this.visible = visible
    if (!visible) {
      if (was) this.hiddenAt = performance.now()
      return
    }
    if (!was) this.shownAgain()
    void this.drain()
  }

  /** The view is shown after having been hidden: the picture is brought back on the screen and asked for whole. */
  private shownAgain(): void {
    const hiddenAt = this.hiddenAt
    this.hiddenAt = null
    if (hiddenAt === null || this.disposed) return
    // Now, and once more after the panel's `display` changed: the panel calls this from a watcher, before the page is
    // updated, and the drawing that brings the picture back must not depend on that order.
    this.surface?.touch()
    requestAnimationFrame(() => {
      if (this.visible && !this.disposed) this.surface?.touch()
    })
    const keyAsked = this.view !== null
    this.watchFirstPicture('shown', Math.round(performance.now() - hiddenAt), keyAsked)
    if (keyAsked) this.askKey()
  }

  /**
   * Notes in the window's view log how long the first picture took after an open or a show (job-7328): written once the
   * key picture is drawn, or after 30 s.
   */
  private watchFirstPicture(event: 'opened' | 'shown', hiddenMs: number, keyAsked: boolean): void {
    clearTimeout(this.noteTimer)
    this.timing = { event, at: performance.now(), hiddenMs, keyAsked, queued: this.queue.length, drawn: this.stats.rects, bytes: this.stats.bytes, keys: this.picture?.stats.keys ?? 0, first: -1, key: -1, keyBytes: 0 }
    this.noteTimer = window.setTimeout(() => this.writeNote(), 30000)
  }

  /** After each drawn message: the first one and the key picture of an open or a show are timed. */
  private timeDrawn(): void {
    const t = this.timing
    if (!t) return
    const ms = Math.round(performance.now() - t.at)
    if (t.first < 0) t.first = ms
    if (t.key < 0 && (this.picture?.stats.keys ?? 0) > t.keys) {
      t.key = ms
      t.keyBytes = this.stats.bytes - t.bytes
      clearTimeout(this.noteTimer)
      // A moment later, so the rest of the key picture is drawn before the canvas is sampled.
      this.noteTimer = window.setTimeout(() => this.writeNote(), 500)
    }
  }

  private writeNote(): void {
    const t = this.timing
    this.timing = null
    if (!t || this.disposed) return
    const note: ViewShownNote = {
      event: t.event,
      kind: this.protocol,
      core: this.protocol === 'install' ? 'unknown' : (coreRow(this.core ?? shownCore())?.transport ?? 'unknown'),
      hidden_ms: t.hiddenMs,
      first_ms: t.first,
      key_ms: t.key,
      key_bytes: t.keyBytes,
      width: this.canvas?.width ?? 0,
      height: this.canvas?.height ?? 0,
      queued: t.queued,
      drawn: this.stats.rects - t.drawn,
      key_asked: t.keyAsked,
      key_arrived: t.key >= 0,
      uniform: this.surface?.looksUniform() ?? true,
      context_lost: this.contextLost,
    }
    api.viewShownNote(note).catch(() => {})
  }

  /** The view has ended, also when that was not drawn yet: a hidden view reads nothing (see `drain`). */
  get over(): boolean {
    return this.state.status === 'ended' || this.queue.some((m) => !(m instanceof ArrayBuffer) && m.type === 'closed')
  }

  focus(): void {
    if (this.instead) return this.instead()
    this.canvas?.focus({ preventScroll: true })
  }

  /** Pastes text into the page (web only). */
  private paste(text: string): void {
    if (!text || !this.live()) return
    this.clipboardProblem(null)
    // An older core does not know the event and would drop it without an answer: it gets the text as typed, as before.
    if (!coreSupports(this.core, 'web_clipboard_get')) {
      this.send({ type: 'text', text: text.slice(0, MAX_TEXT) })
      return
    }
    if (text.length > MAX_TEXT_BYTES || new TextEncoder().encode(text).length > MAX_TEXT_BYTES) {
      this.clipboardProblem({ code: 'clipboard_too_large', data: { limit: MAX_TEXT_BYTES } })
      return
    }
    this.send({ type: 'paste', text })
  }

  /** The person copied in the page: the text goes to the clipboard of this computer. */
  private async copied(): Promise<void> {
    if (!this.live() || !this.copyGate.accepts(performance.now(), document.hasFocus())) return
    try {
      const { text } = await api.webClipboardGet(this.name, this.core)
      if (!text) return
      await writeClipboard(text)
      this.clipboardProblem(null)
    } catch (e) {
      this.clipboardProblem(asApiError(e))
    }
  }

  /** Shows a clipboard problem; `null` takes only an earlier one of the clipboard away. */
  private clipboardProblem(problem: ApiError | null): void {
    if (problem || this.state.problem?.code.startsWith('clipboard_')) this.state.problem = problem
  }

  /** The user has control and the view runs: what the user does goes to the session. */
  get interactive(): boolean {
    return this.live()
  }

  async dispose(): Promise<void> {
    if (this.disposed) return
    this.disposed = true
    clearTimeout(this.noteTimer)
    this.releaseAll()
    cancelAnimationFrame(this.moveFrame)
    for (const off of this.detach.splice(0)) off()
    this.queue = []
    this.surface?.dispose()
    const view = this.view
    if (view !== null) await VIEW[this.protocol].close(view, this.core, this.name).catch(() => {})
  }

  // ---- the stream

  private onMessage(m: RdpViewMessage): void {
    if (this.disposed) return
    if (m instanceof ArrayBuffer) this.queue.push(m)
    else if (m.type === 'pointer') {
      // Not queued: it changes often and is not acknowledged, so it is applied at once (a hidden view would pile them).
      this.state.pointer = { x: m.x, y: m.y, visible: m.visible }
      return
    } else if (m.type === 'copied') {
      void this.copied()
      return
    } else this.queue.push(m)
    void this.drain()
  }

  /** Draws what is queued, in order, one at a time; stops while the view is hidden. */
  private async drain(): Promise<void> {
    if (this.drawing) return
    this.drawing = true
    try {
      while (this.queue.length && this.visible && !this.disposed) {
        const m = this.queue.shift()!
        if (m instanceof ArrayBuffer) {
          await this.draw(m)
          this.timeDrawn()
          this.acks++
          this.flushAcks()
        } else if (m.type === 'size') {
          this.resize(m.width, m.height)
        } else {
          this.releaseAll()
          this.state.reason = m.reason
          this.state.code = m.code
          this.state.status = 'ended'
        }
      }
    } finally {
      this.drawing = false
    }
  }

  private resize(width: number, height: number): void {
    this.state.width = width
    this.state.height = height
    const c = this.canvas
    if (c && (c.width !== width || c.height !== height)) {
      c.width = width
      c.height = height
    }
  }

  private async draw(buf: ArrayBuffer): Promise<void> {
    this.stats.rects++
    this.stats.bytes += buf.byteLength
    const picture = this.picture
    if (!picture) return
    // A message that cannot be drawn is still acknowledged, so the stream goes on; the decoder asks for a key.
    await picture.apply(buf)
    const p = picture.stats
    Object.assign(this.stats, { jpeg: p.jpeg, palette: p.palette, copy: p.copy, refs: p.refs, failed: p.failed, skipped: p.skipped, keysAsked: p.keysAsked, keys: p.keys })
  }

  /** Asks the core for a key picture: not the user's input, so it goes whoever has control. */
  private askKey(): void {
    if (this.disposed || this.view === null) return
    VIEW[this.protocol].input(this.name, [{ type: 'refresh' }], this.core).catch(() => {})
  }

  /** At most one acknowledgement call at a time; the counts that arrive meanwhile are sent together. */
  private flushAcks(): void {
    if (this.ackBusy || this.acks === 0 || this.view === null || this.disposed) return
    const n = this.acks
    this.acks = 0
    this.ackBusy = true
    VIEW[this.protocol]
      .ack(this.view, n, this.core)
      .catch(() => {})
      .finally(() => {
        this.ackBusy = false
        this.flushAcks()
      })
  }

  // ---- the user's input

  /** Desktop coordinates of a pointer event on the scaled canvas. */
  private toDesktop(e: MouseEvent): { x: number; y: number } {
    const r = this.canvas!.getBoundingClientRect()
    const fx = r.width ? (e.clientX - r.left) / r.width : 0
    const fy = r.height ? (e.clientY - r.top) / r.height : 0
    const clamp = (v: number, max: number) => Math.min(Math.max(0, Math.floor(v)), Math.max(0, max - 1))
    return { x: clamp(fx * this.state.width, this.state.width), y: clamp(fy * this.state.height, this.state.height) }
  }

  private live(): boolean {
    return !this.disposed && this.state.status === 'running' && this.inputAllowed()
  }

  /** Mouse and keyboard events go through the queue of input-queue.ts: in order, one call at a time. */
  private send(...events: RdpInput[]): void {
    this.input.push(events)
  }

  /** A key event: RDP sends the key by its place (`code`); VNC and the web also need the character (`key`). */
  private keyEvent(code: string, key: string, down: boolean): RdpInput {
    return this.protocol === 'rdp' || this.protocol === 'install' ? { type: 'key', code, down } : { type: 'key', code, key, down }
  }

  /** Releases every key and button the session has as pressed (the view lost the keyboard, or the control). */
  releaseAll(): void {
    const ups: RdpInput[] = [
      ...[...this.buttons].map((button): RdpInput => ({ type: 'button', button, down: false })),
      ...[...this.keys].map(([code, key]): RdpInput => this.keyEvent(code, key, false)),
    ]
    this.keys.clear()
    this.buttons.clear()
    if (ups.length && this.view !== null && !this.disposed && this.inputAllowed()) this.send(...ups)
  }

  /** Sends a key combination by name (`ctrl+alt+Delete`, `super+r`): the buttons of the panel. */
  combo(name: string): void {
    if (this.live()) this.send({ type: 'combo', name })
  }

  /** The person's own press: a script's event does not count. */
  private notePress(e: Event): void {
    if (e.isTrusted) this.copyGate.noteInput(performance.now())
  }

  private listen(c: HTMLCanvasElement): void {
    const on = <K extends keyof HTMLElementEventMap>(type: K, fn: (e: HTMLElementEventMap[K]) => void, options?: AddEventListenerOptions) => {
      c.addEventListener(type, fn as EventListener, options)
      this.detach.push(() => c.removeEventListener(type, fn as EventListener, options))
    }
    on('pointermove', (e) => {
      if (!this.live()) return
      // One move a frame at most: the last position wins.
      this.moveTo = this.toDesktop(e)
      if (this.moveFrame) return
      this.moveFrame = requestAnimationFrame(() => {
        this.moveFrame = 0
        if (this.moveTo && this.live()) this.send({ type: 'move', ...this.moveTo })
        this.moveTo = null
      })
    })
    on('pointerdown', (e) => {
      this.focus()
      const button = BUTTONS[e.button]
      if (!this.live() || !button) return
      this.notePress(e)
      e.preventDefault()
      // The release then comes here even outside the canvas. A pointer the platform does not know (a pen that left)
      // throws; the press is sent all the same.
      try {
        c.setPointerCapture?.(e.pointerId)
      } catch {
        /* not captured */
      }
      this.buttons.add(button)
      this.send({ type: 'move', ...this.toDesktop(e) }, { type: 'button', button, down: true })
    })
    on('pointerup', (e) => {
      const button = BUTTONS[e.button]
      if (!button || !this.buttons.has(button)) return
      e.preventDefault()
      this.buttons.delete(button)
      this.notePress(e)
      if (this.live()) this.send({ type: 'move', ...this.toDesktop(e) }, { type: 'button', button, down: false })
      if (button === 'left' && this.live()) this.onClick?.()
    })
    // The session's own context menu, not the page's.
    on('contextmenu', (e) => {
      if (this.live()) e.preventDefault()
    })
    on(
      'wheel',
      (e) => {
        if (!this.live()) return
        e.preventDefault()
        // 120 units a notch, positive away from the user (up) or to the right. Pixels: about 100 a notch; lines: 3.
        const per = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 120 : 1.2
        const vertical = Math.round(-e.deltaY * per)
        const horizontal = Math.round(e.deltaX * per)
        const events: RdpInput[] = []
        if (vertical) events.push({ type: 'wheel', vertical: true, units: vertical })
        if (horizontal) events.push({ type: 'wheel', vertical: false, units: horizontal })
        if (events.length) this.send(...events)
      },
      { passive: false },
    )
    on('keydown', (e) => {
      // The window's own shortcuts ran before (keyboard.ts, capture phase) and stopped the event.
      if (!this.live() || e.isComposing) return
      this.notePress(e)
      if (this.protocol === 'web') {
        // The paste event that follows carries the window's clipboard (below); the key itself is not sent.
        if (isPaste(e)) return
        const text = altGraphText(e)
        if (text) {
          e.preventDefault()
          this.send({ type: 'text', text })
          return
        }
      }
      e.preventDefault()
      // A browser has no Ctrl+Alt+Del or Start menu: the web view sends Alt+Home and the like as the keys they are.
      const combo = this.protocol === 'web' ? null : remoteCombo(e)
      if (combo) {
        if (!e.repeat) this.send({ type: 'combo', name: combo })
        return
      }
      if (!e.code) return
      // A repeat keeps the `key` of the first press (VNC: the key-up must release the keysym that was pressed).
      const key = this.keys.get(e.code) ?? e.key
      this.keys.set(e.code, key)
      this.send(this.keyEvent(e.code, key, true))
    })
    on('keyup', (e) => {
      const key = this.keys.get(e.code)
      if (key === undefined) return
      e.preventDefault()
      this.keys.delete(e.code)
      if (this.live()) this.send(this.keyEvent(e.code, key, false))
    })
    on('blur', () => this.releaseAll())
    // A lost 2D context comes back empty: the whole picture is asked for again (job-7328).
    on('contextlost', () => {
      this.contextLost++
    })
    on('contextrestored', () => this.askKey())
    if (this.protocol !== 'web') return
    // What an input method composed is inserted as text; a paste is a paste for the page. The canvas is not editable, so
    // the paste event goes to the focused canvas or to the document; either way it is taken while the canvas has the keyboard.
    on('compositionend', (e) => {
      if (this.live() && e.data) this.send({ type: 'text', text: e.data.slice(0, MAX_TEXT) })
    })
    const onPaste = (e: ClipboardEvent) => {
      if (document.activeElement !== c || !this.live()) return
      e.preventDefault()
      this.paste(e.clipboardData?.getData('text/plain') ?? '')
    }
    document.addEventListener('paste', onPaste)
    this.detach.push(() => document.removeEventListener('paste', onPaste))
  }
}
