// The PowerShell of one RDP session in its desktop tab (PowerShellPanel.vue): the commands the core lists, followed live, and
// the person's own actions. One per RDP tab (workspace.ts), so what was read, the command line and the person's earlier
// commands stay while the tab shows the desktop, and go with the tab.
//
// The core says that something changed (`rdp-powershell`, without texts); the page asks for what changed after its cursor.
// It asks only while the view is on the screen: a hidden one notes that it is behind and reads when it is shown. One
// question at a time, so the pages come in order. After a gap of the link the events of the gap are gone, so the view reads
// again (`core-events-missed`).
//
// A password is never here: it goes from its field straight into the call (powershell-log.ts `sendSecret`).
import { markRaw, reactive } from 'vue'
import { api, asApiError, listenCore, POWERSHELL_EVENT, type ApiError, type PowerShellChanged, type PowerShellEntry, type PowerShellPage, type PowerShellView } from './api'
import { CommandHistory, firstPage, laterPage, MAX_COMMANDS, sameSession, sendSecret, wholeLog, type CommandLog } from './powershell-log'

export interface PowerShellState {
  /** The tab shows PowerShell in place of the desktop. */
  shown: boolean
  /** As the last page said it: for a tab of a core that is not the active one, whose session row the page does not have. */
  view: PowerShellView | null
  entries: PowerShellEntry[]
  earlier: boolean
  /** The older ones were asked for: what is still missing the core does not keep. */
  allRead: boolean
  /** The core has answered at least once. */
  loaded: boolean
  /** The commands could not be read. */
  error: ApiError | null
  /** The core does not know the commands of this view. */
  tooOld: boolean
  /** The start or the command that was refused last. */
  problem: ApiError | null
  /** This window has asked for a new PowerShell and waits for it. */
  starting: boolean
  /** The question before a start is open. */
  asking: boolean
  /** What stands on the command line. */
  line: string
}

const open = new Set<PowerShellSession>()
let listening = false
function listenOnce(): void {
  if (listening) return
  listening = true
  const each = (core: string, f: (s: PowerShellSession) => void) => open.forEach((s) => s.core === core && f(s))
  void listenCore<PowerShellChanged>(POWERSHELL_EVENT, (c, core) => each(core, (s) => s.name === c.name && s.changed(c.revision))).catch(() => (listening = false))
  void listenCore('core-events-missed', (_, core) => each(core, (s) => s.behind())).catch(() => {})
}

export class PowerShellSession {
  readonly state: PowerShellState = reactive({ shown: false, view: null, entries: [], earlier: false, allRead: false, loaded: false, error: null, tooOld: false, problem: null, starting: false, asking: false, line: '' })
  readonly history = new CommandHistory()
  private log: CommandLog | null = null
  private stale = true
  /** The name may belong to another session by now, which counts its changes from the start: `log` may be of the old one. */
  private unsure = false
  private reading = false
  private visible = false
  private gone = false
  /** The commands go to the core one after another, in the order they were typed. */
  private sending: Promise<unknown> = Promise.resolve()

  constructor(
    readonly name: string,
    readonly core: string | null,
  ) {
    listenOnce()
    open.add(this)
    markRaw(this)
  }

  dispose(): void {
    this.gone = true
    open.delete(this)
    this.state.line = ''
  }

  setVisible(visible: boolean): void {
    this.visible = visible
    if (visible) void this.read()
  }

  changed(revision: number): void {
    if (this.log && revision === this.log.next) return
    if (this.log && revision < this.log.next) this.unsure = true
    this.behind()
  }

  /** The session is gone. Its commands stay on the screen; a session that comes back under the name is looked at anew. */
  ended(): void {
    this.unsure = true
    this.stale = true
  }

  behind(): void {
    this.stale = true
    void this.read()
  }

  /** Reads what is new; after an error only when asked again or when something changed. */
  async read(): Promise<void> {
    if (this.reading || !this.visible || !this.stale || this.gone) return
    this.reading = true
    try {
      while (this.stale && this.visible && !this.gone) {
        this.stale = false
        const before: CommandLog | null = this.log
        const anew: boolean = !before || this.unsure
        this.unsure = false
        const p: PowerShellPage = await api.rdpPowershellView(this.name, anew ? null : before!.next, null, this.core).catch((e) => {
          this.unsure ||= anew
          throw e
        })
        this.state.view = p.powershell
        if (before && anew && sameSession(before, firstPage(p))) {
          // The same session after all: what changed since is asked for as always, and nothing that is shown goes away.
          this.stale = true
          continue
        }
        const now: CommandLog | null = anew ? firstPage(p) : laterPage(before!, p)
        if (anew || !now) this.state.allRead = false
        this.show(now)
        if (!now || p.more) this.stale = true
      }
      this.state.error = null
      this.state.loaded = true
    } catch (e) {
      this.failed(e)
    } finally {
      this.reading = false
    }
  }

  /** The older commands the core still has. */
  async readEarlier(): Promise<void> {
    if (this.reading || this.gone || !this.log) return
    this.reading = true
    try {
      const now = await wholeLog(this.log, (after) => api.rdpPowershellView(this.name, after, MAX_COMMANDS, this.core))
      this.show(now)
      this.state.allRead = Boolean(now)
      if (!now) this.stale = true
      this.state.error = null
    } catch (e) {
      this.failed(e)
    } finally {
      this.reading = false
    }
    // What changed while the older ones were read.
    void this.read()
  }

  private show(log: CommandLog | null): void {
    this.log = log
    this.state.entries = log?.entries ?? []
    this.state.earlier = log?.earlier ?? false
  }

  private failed(e: unknown): void {
    const error = asApiError(e)
    this.stale = true
    if (error.code === 'unknown_command') this.state.tooOld = true
    this.state.error = error
  }

  /** False when the core refused; the reason is in `state.problem`. */
  private async act(fn: () => Promise<unknown>): Promise<boolean> {
    this.state.problem = null
    try {
      await fn()
      return true
    } catch (e) {
      this.state.problem = asApiError(e)
      return false
    } finally {
      this.behind()
    }
  }

  async start(): Promise<boolean> {
    if (this.state.starting) return false
    this.state.starting = true
    try {
      return await this.act(() => api.rdpPowershellStart(this.name, this.core))
    } finally {
      this.state.starting = false
    }
  }

  /** Sends what stands on the command line; it leaves the line at once and comes back when the core refuses it. */
  async run(command: string): Promise<boolean> {
    this.history.add(command)
    this.state.line = ''
    const turn = this.sending.then(() => this.act(() => api.rdpPowershellRun(this.name, command, this.core)))
    this.sending = turn
    const sent = await turn
    if (!sent && this.state.line === '') this.state.line = command
    return sent
  }

  /** Throws the core's error: the form that has the field says it. */
  async setPassword(variable: string, account: string | null, field: { value: string }): Promise<void> {
    try {
      await sendSecret(field, (value) => api.rdpPowershellPassword(this.name, variable, account, value, this.core))
    } finally {
      this.behind()
    }
  }
}
