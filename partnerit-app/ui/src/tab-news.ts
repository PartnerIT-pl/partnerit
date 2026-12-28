// What goes on in a terminal's tab, for whoever looks at the strip: its agent works, waits for the person or has finished an answer
// nobody has seen, or a program wrote something while the person looked elsewhere. The strip shows it as a mark
// (TerminalWorkspace.vue `markOf`). Nothing is announced and no notification is shown.
//
// An agent's state is the core's (`activity`, from the hooks of its CLI). Its tab never has "new output": a CLI
// draws all the time, and before the first prompt, while the core says `none`, its own first screen. For every other terminal the page looks at what is on the screen: the mark is set once and then left
// alone until the tab is looked at, so constant output does not make it flicker. A program on the whole screen (an editor, a
// pager, tmux) redraws too, and gets no mark.
import type { IMarker } from '@xterm/xterm'
import { shallowReactive } from 'vue'
import type { AgentActivity } from './api'
import { agentOf } from './services'
import { isFinished, isNew, lastRow, REDRAW_MS, scrolledBy, START_MS } from './tab-news-rules'
import type { Tab } from './workspace'

export type News = 'finished' | 'output'

const marks = shallowReactive(new Map<number, News>())
export const newsOf = (key: number): News | null => marks.get(key) ?? null

const NONE: AgentActivity = { state: 'none', since: 0 }
/** What the core says the agent of `terminal` does; `none` without an agent there or from an older core. */
export const activityAt = (terminal: string | null, core?: string | null): AgentActivity => agentOf(terminal, core)?.activity ?? NONE
/** The same for a tab. Its terminal has an id once it has started, which is not reactive; its state is. */
export const activityOf = (tab: Tab): AgentActivity => (tab.agent && tab.session.state.status !== 'starting' ? activityAt(tab.session.id, tab.session.core) : NONE)

/** Output is looked at this often: a program's drawing comes in pieces, and between them the cursor is anywhere. */
const LOOK_MS = 250

class Watched {
  private readonly tab: Tab
  private looked = true
  /** The person has seen the tab since the window opened it. */
  private met = false
  private timer: number | undefined
  private redrawnAt = performance.now()
  private repaints = 0
  /** The end of the text when the tab was last looked at; null while a program has the whole screen. */
  private left: { from: number; baseY: number; above: IMarker | undefined } | null = null
  /** The last the page knew of the agent. */
  private activity: AgentActivity | null = null

  constructor(tab: Tab) {
    this.tab = tab
    const { term } = tab.session
    // The terminal takes its listeners with it.
    term.onResize(() => (this.redrawnAt = performance.now()))
    term.onWriteParsed(() => this.wrote())
  }

  look(at: boolean): void {
    if (at) this.met = true
    if (at === this.looked) return
    this.looked = at
    window.clearTimeout(this.timer)
    this.timer = undefined
    if (at) {
      marks.delete(this.tab.key)
      this.leave(null)
    } else if (!this.tab.agent) this.here()
  }

  /** The agent's state, each time the core tells it. A list without the agent (its core is being linked again) says nothing. */
  tell(now: AgentActivity | null): void {
    if (!now) return
    const { key } = this.tab
    if (now.state !== 'none') {
      if (!this.looked && isFinished(this.activity, now)) marks.set(key, 'finished')
      else if (now.state !== 'done') marks.delete(key)
    }
    this.activity = { ...now }
  }

  dispose(): void {
    window.clearTimeout(this.timer)
    this.leave(null)
    marks.delete(this.tab.key)
  }

  private leave(left: typeof this.left): void {
    this.left?.above?.dispose()
    this.left = left
  }

  /** From here on, what is written below is new. */
  private here(): void {
    const { term } = this.tab.session
    const { active, normal } = term.buffer
    // The marker is in the history, above the screen: a program that clears the screen takes those on it away.
    if (active.type === 'alternate') this.leave(null)
    else this.leave({ from: lastRow(normal), baseY: normal.baseY, above: normal.baseY ? term.registerMarker(-normal.cursorY - 1) : undefined })
  }

  private wrote(): void {
    const { session, key, agent } = this.tab
    if (agent) return
    if (session.stats.repaints !== this.repaints) {
      this.repaints = session.stats.repaints
      this.redrawnAt = performance.now()
    }
    if (session.state.status === 'starting') this.redrawnAt = performance.now()
    if (!this.looked && !marks.has(key)) this.timer ??= window.setTimeout(() => this.compare(), LOOK_MS)
  }

  private compare(): void {
    this.timer = undefined
    const { term } = this.tab.session
    if (term.buffer.active.type === 'alternate') return
    const { left } = this
    const now = term.buffer.normal
    const scrolled = left && scrolledBy(left, { baseY: now.baseY, line: left.above && !left.above.isDisposed ? left.above.line : null })
    if (!left || scrolled === null || performance.now() - this.redrawnAt < (this.met ? REDRAW_MS : START_MS)) return this.here()
    if (!isNew({ last: lastRow(now), from: left.from, scrolled })) return
    marks.set(this.tab.key, 'output')
    this.leave(null)
  }
}

const watched = new Map<number, Watched>()

/** The terminals' tabs there are, which of them the person sees now, and what their agents do. */
export function followTabs(tabs: { tab: Tab; seen: boolean; activity: AgentActivity | null }[]): void {
  for (const [key, w] of watched) {
    if (tabs.some((x) => x.tab.key === key)) continue
    w.dispose()
    watched.delete(key)
  }
  for (const { tab, seen, activity } of tabs) {
    let w = watched.get(tab.key)
    if (!w) watched.set(tab.key, (w = new Watched(tab)))
    w.look(seen)
    w.tell(activity)
  }
}
