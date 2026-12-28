// Show and End for an agent of the Sessions panel, also one that runs in its core with no tab (job-48yx): the decisions
// are in agent-reopen.ts, bound here to the workspace and the window's commands. Agents of a core reached through
// another machine (a jumphost) work the same way: every command names the agent's core, and the window routes it.
import { invoke } from '@tauri-apps/api/core'
import { watch } from 'vue'
import { askWithoutTab, closeTabByPerson, endWithoutTab, type RunningProgram } from './agent-programs'
import { api, asApiError, type AgentView } from './api'
import { coreLinkDown } from './cores'
import { endAgent as endWith, reopenAgent, type EndDeps, type EndOutcome, type Problem, type ReopenDeps, type ReopenOutcome } from './agent-reopen'
import { agentsFor } from './services'
import { elsewhereTab } from './tab-moves'
import { activate, agentTabFor, dropTab, openRunningAgentTab, type Tab } from './workspace'

export type { EndOutcome, ProblemCode, ReopenOutcome } from './agent-reopen'

const coreOf = (a: { core?: string | null }): string | null => a.core ?? null
const on = (core: string | null) => (core ? { coreId: core } : {})

/** The agents whose tab is being opened again: a second click meanwhile shows the same tab. */
const opening = new Map<string, Promise<ReopenOutcome<Tab>>>()

const listed = (a: { terminal: string; core?: string | null }) => agentsFor(coreOf(a)).some((x) => x.terminal === a.terminal && !x.ended)
const tabOf = (a: { terminal: string; core?: string | null }) => agentTabFor(a.terminal, coreOf(a))

const reopenDeps: ReopenDeps<Tab> = {
  linkDown: coreLinkDown,
  listed,
  tabOf,
  show(tab) {
    activate(tab.key)
    requestAnimationFrame(() => tab.session.focus())
  },
  open: (a, opener) => openRunningAgentTab(a.cli as AgentView['cli'], a.terminal, coreOf(a), opener),
  started: (tab) =>
    new Promise<Problem | null>((resolve) => {
      const stop = watch(
        () => tab.session.state.status,
        (status) => {
          if (status === 'starting') return
          queueMicrotask(() => stop())
          resolve(status === 'error' ? (tab.session.state.error ?? { code: 'failed' }) : null)
        },
        { immediate: true },
      )
    }),
  drop: dropTab,
  resize: (terminal, cols, rows, core) => api.resize(terminal, cols, rows, core),
}

/**
 * Show: the agent's tab, opened again when it has none (agent-reopen.ts). The tab is made and shown at once; the promise
 * settles once its terminal is attached. Never rejects: a failure is `{ ok: false, code }`, and the tab made for it is
 * removed again. Codes: `agent_gone` (the launch is no longer in its core), `core_not_linked` (its core's link is down),
 * else the window's or the core's error code, with the error in `error`.
 */
export function reopenAgentTab(a: AgentView): Promise<ReopenOutcome<Tab>> {
  const key = `${coreOf(a) ?? ''}\u0000${a.terminal}`
  const pending = opening.get(key)
  if (pending) return pending
  const run = reopenAgent(reopenDeps, a)
    .catch((e): ReopenOutcome<Tab> => ({ ok: false, code: asApiError(e).code, error: asApiError(e) }))
    .finally(() => opening.delete(key))
  opening.set(key, run)
  return run
}

const endDeps: EndDeps<Tab> = {
  linkDown: coreLinkDown,
  listed,
  tabOf,
  closeTab: (tab) => closeTabByPerson(tab.key),
  async running(a) {
    try {
      return (await invoke<{ programs: RunningProgram[] }>('agent_programs', { terminal: a.terminal, ...on(coreOf(a)) })).programs
    } catch (e) {
      // An older core cannot say, as when a tab is closed (agent-programs.ts); a core that cannot be reached is a failure.
      if (asApiError(e).code === 'core_not_linked') throw e
      return []
    }
  },
  ask: (a, running) => askWithoutTab(a.terminal, coreOf(a), a.cli, running),
  close: (a, programs) => endWithoutTab(a.terminal, coreOf(a), programs),
}

/**
 * End: the agent's launch ends in its core as closing its tab does (agent-reopen.ts). It asks no confirmation itself;
 * when programs the agent started still run, the programs question (AgentProgramsDialog.vue) is shown and its answer
 * ends the agent (`{ outcome: 'asked' }`). An agent with a tab has that tab closed (`'tab'`). Never rejects; codes as
 * for {@link reopenAgentTab}.
 */
export function endAgent(a: AgentView): Promise<EndOutcome> {
  return endWith(endDeps, a).catch((e): EndOutcome => ({ outcome: 'failed', code: asApiError(e).code, error: asApiError(e) }))
}

/** Whether the agent has a tab in a window, also one still opening (the panel offers Show for it either way). */
export const agentHasTab = (a: AgentView): boolean => Boolean(tabOf(a) || elsewhereTab(a.core, { terminal: a.terminal }))
