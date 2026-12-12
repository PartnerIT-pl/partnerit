// The agent CLIs of the PartnerIT core in use (the core's command `agent_clis`): whether each one is installed and
// logged in under the core's account. Read when a view that shows them opens. The words say "on the core's computer",
// which is this computer only for the local core: a CLI is installed and logged in where the core runs.
import { reactive } from 'vue'
import { api, type AgentCliState } from './api'

type T = (key: string, named?: Record<string, unknown>) => string

/** `list` is null until read; `failed` when the core did not answer (a link that went away). */
export const agentClis = reactive({ list: null as AgentCliState[] | null, failed: false, reading: false })

export async function readAgentClis(): Promise<void> {
  if (agentClis.reading) return
  agentClis.reading = true
  try {
    agentClis.list = await api.agentClis()
    agentClis.failed = false
  } catch {
    agentClis.list = null
    agentClis.failed = true
  } finally {
    agentClis.reading = false
  }
}

/** The state in two or three words: "Logged in", "Not logged in", "Not installed", "Login state unknown". */
export function cliStateText(t: T, c: AgentCliState): string {
  if (!c.installed) return t(c.outside_path ? 'agent.cliState.outsidePath' : 'agent.cliState.missing')
  if (c.login === 'logged_in') return t('agent.cliState.loggedIn')
  if (c.login === 'not_logged_in') return t('agent.cliState.notLoggedIn')
  return t('agent.cliState.unknown')
}

/** A state that refuses a launch needs attention; a state that could not be read does not refuse it. */
export function cliTone(c: AgentCliState): 'success' | 'warning' | 'neutral' {
  if (!c.installed || c.login === 'not_logged_in') return 'warning'
  return c.login === 'logged_in' ? 'success' : 'neutral'
}

/**
 * What to do about a state that refuses a launch, as one sentence around a literal (a command or a path) that is shown
 * as code: `before`, `literal`, `after`. Null when nothing needs doing.
 */
export function cliAdvice(
  t: T,
  c: { installed: boolean; outside_path?: string | null; login?: string | null; login_command?: string | null },
): { before: string; literal: string; after: string } | null {
  if (!c.installed && c.outside_path) return { before: t('agent.cliAdvice.outsideBefore'), literal: c.outside_path, after: t('agent.cliAdvice.outsideAfter') }
  if (!c.installed) return { before: t('agent.cliAdvice.missingBefore'), literal: '~/.local/bin', after: t('agent.cliAdvice.missingAfter') }
  if (c.login === 'not_logged_in' && c.login_command) return { before: t('agent.cliAdvice.loginBefore'), literal: c.login_command, after: t('agent.cliAdvice.loginAfter') }
  return null
}
