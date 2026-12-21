// Programs with a window that an agent started and that still run when the agent ends (crates/services/src/display/programs.rs).
// Nobody ends them silently and nobody decides for the person:
//   - the person closes the agent's tab: the core is asked what runs; when something does, the question comes before the end
//     (AgentProgramsDialog.vue) and the answer goes with the close. Nothing running, or an older core: the tab just closes;
//   - the agent ended by itself: no dialog. The card of its display in the Sessions panel asks, and counts as waiting
//     (session-wait.ts);
//   - programs the person kept are the person's: their card offers Show and the end of them;
//   - the person ends an agent that has no tab (the Sessions panel's End, agent-reopen.ts): the same question, and the
//     answer goes with that end.
import { invoke } from '@tauri-apps/api/core'
import { reactive } from 'vue'
import { asApiError, type ApiError, type DisplayView } from './api'
import { itemKey } from './cores'
import { agentOf, services } from './services'
import { closeTab, isDesktop, stripTabs, type Tab } from './workspace'

export interface RunningProgram {
  /** The executable's file name; empty when it is not known. */
  program: string
  terminal: string | null
}
export type ProgramsAnswer = 'keep' | 'end'

type T = (key: string, named?: Record<string, unknown>) => string

/** The names of running programs, each once with its number: "gimp, python3 (2)". */
export function runningNames(t: T, running: RunningProgram[]): string {
  const count = new Map<string, number>()
  for (const { program } of running) count.set(program, (count.get(program) ?? 0) + 1)
  return [...count].map(([name, n]) => (n > 1 ? `${name || t('programs.unnamed')} (${n})` : name || t('programs.unnamed'))).join(', ')
}

/**
 * The question before an agent's tab is closed: `tab` is the tab's key; null when the agent has no tab and `terminal`
 * on `core` is ended without one (agent-reopen.ts).
 */
export interface ClosingAsk {
  tab: number | null
  terminal?: string
  core?: string | null
  cli: string
  running: RunningProgram[]
}

/** The question before an agent's tab is closed. */
export const closing = reactive({
  ask: null as ClosingAsk | null,
  busy: null as ProgramsAnswer | null,
  problem: null as ApiError | null,
})
/** The tabs whose core is being asked: a second click meanwhile asks nothing. */
const asking = new Set<number>()
const on = (core: string | null) => (core ? { coreId: core } : {})

/** Closes a tab as the person does it. An agent's tab whose programs run stays until the question is answered. */
export async function closeTabByPerson(key: number): Promise<void> {
  const tab = stripTabs().find((x) => x.key === key)
  if (!tab || isDesktop(tab) || !tab.agent || !tab.session.id || tab.session.state.status !== 'running' || !agentOf(tab.session.id, tab.session.core)) return closeTab(key)
  if (asking.has(key) || closing.ask) return
  asking.add(key)
  let running: RunningProgram[] = []
  try {
    running = (await invoke<{ programs: RunningProgram[] }>('agent_programs', { terminal: tab.session.id, ...on(tab.session.core) })).programs
  } catch {
    // An older core cannot say. A core that can marks the display itself, and its card asks.
  } finally {
    asking.delete(key)
  }
  if (!running.length) return closeTab(key)
  Object.assign(closing, { ask: { tab: key, cli: tab.agent, running }, busy: null, problem: null })
}

/**
 * Ends agent terminal `terminal` on `core` that has no tab in the window (agent-reopen.ts): `tab: false` makes the core
 * record the end as the person's, not as a closed tab. `programs` is the answer to the programs question, if it was asked.
 */
export function endWithoutTab(terminal: string, core: string | null, programs: ProgramsAnswer | null): Promise<void> {
  return invoke<void>('terminal_close', { id: terminal, tab: false, ...(programs ? { programs } : {}), ...on(core) })
}

/** The programs question for an agent with no tab; its answer ends the agent (`answerClosing`). False when a question is
 *  already shown: nothing more is asked meanwhile. */
export function askWithoutTab(terminal: string, core: string | null, cli: string, running: RunningProgram[]): boolean {
  if (closing.ask) return false
  Object.assign(closing, { ask: { tab: null, terminal, core, cli, running }, busy: null, problem: null })
  return true
}

export async function answerClosing(answer: ProgramsAnswer): Promise<void> {
  const ask = closing.ask
  if (!ask || closing.busy) return
  const tab = ask.tab === null ? undefined : (stripTabs().find((x) => x.key === ask.tab) as Tab | undefined)
  closing.busy = answer
  closing.problem = null
  try {
    // The end of the programs takes up to some seconds; the tab goes when they are gone.
    if (ask.tab === null && ask.terminal) await endWithoutTab(ask.terminal, ask.core ?? null, answer)
    else if (tab?.session.id) await invoke('terminal_close', { id: tab.session.id, programs: answer, ...on(tab.session.core) })
    closing.ask = null
    if (tab) await closeTab(tab.key)
  } catch (e) {
    closing.problem = asApiError(e)
  } finally {
    closing.busy = null
  }
}

/** The agent goes on. */
export function cancelClosing(): void {
  if (!closing.busy) closing.ask = null
}

// ---- displays whose agent has ended

/** The agent ended and the person has not said what becomes of its programs. */
export const leftDisplays = (): DisplayView[] => services.displays.filter((v) => v.left && !v.left.kept)
export const leftKey = (v: DisplayView) => `display:${itemKey(v.core, v.name)}`

export const decidePrograms = (v: DisplayView, decision: ProgramsAnswer) => invoke<{ decision: ProgramsAnswer; programs: number }>('display_programs_decide', { name: v.name, decision, ...on(v.core ?? null) })
