// The agent CLIs of the PartnerIT core in use (the core's command `agent_clis`): whether each one is installed and
// logged in under the core's account. Read when a view that shows them opens. The words say "on the core's computer",
// which is this computer only for the local core: a CLI is installed and logged in where the core runs.
import { reactive, ref } from 'vue'
import { api, type AgentCli, type AgentCliState } from './api'
import { codeParts, type CodePart } from './code-parts.ts'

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

/** The CLIs the window can start, in the core's order (`CliKind::ALL`, crates/mcp/src/launch.rs). */
export const AGENT_CLIS: readonly AgentCli[] = ['claude', 'copilot', 'codex', 'opencode', 'pi']

/**
 * The CLI and directory last chosen in the Start agent dialog, kept while the window is open. An empty directory is the
 * shared `PartnerIT` folder in the home of the core's account, which the core creates at the launch; `~` is that home
 * (the core resolves both). "Ask an agent to find it" starts a new agent with the same choice (ask-agent.ts).
 */
export const agentChoice = { cli: ref<AgentCli>('claude'), directory: ref('') }

/**
 * Where an empty directory leads on the core in use (the core's command `agent_default_directory`, read-only): its path
 * in the core's own notation and whether it exists yet. `path` is null until read, and stays null when the core could
 * not say (no home for its account, a link that went away): the words then name the folder without its path.
 */
export const agentDefault = reactive({ path: null as string | null, exists: true, core: null as string | null })

export async function readAgentDefaultDirectory(core: string | null): Promise<void> {
  try {
    const d = await api.agentDefaultDirectory()
    Object.assign(agentDefault, { path: d.path, exists: d.exists, core })
  } catch {
    Object.assign(agentDefault, { path: null, exists: true, core })
  }
}

/**
 * OpenCode without a connected provider is launched anyway, on OpenCode's free models (the core's `launchable`; owner's
 * decision 2026-12-15), so its "not logged in" is not a refusal.
 */
export const runsWithoutLogin = (c: { cli?: string; login?: string | null }): boolean => c.cli === 'opencode' && c.login === 'not_logged_in'

/** The state in two or three words: "Logged in", "Not logged in", "Not installed", "Login state unknown". */
export function cliStateText(t: T, c: AgentCliState): string {
  if (!c.installed) return t(c.outside_path ? 'agent.cliState.outsidePath' : 'agent.cliState.missing')
  if (runsWithoutLogin(c)) return t('agent.cliState.freeOnly')
  if (c.login === 'logged_in') return t('agent.cliState.loggedIn')
  if (c.login === 'not_logged_in') return t('agent.cliState.notLoggedIn')
  return t('agent.cliState.unknown')
}

/** A state that refuses a launch needs attention; a state that could not be read does not refuse it. */
export function cliTone(c: AgentCliState): 'success' | 'warning' | 'neutral' {
  if (!c.installed || (c.login === 'not_logged_in' && !runsWithoutLogin(c))) return 'warning'
  return c.login === 'logged_in' ? 'success' : 'neutral'
}

/** The login methods the core names in words (`method`, crates/agents/src/cli_state.rs); others are shown as sent. */
const METHODS = new Set(['chatgpt', 'api_key', 'access_token', 'oauth', 'stored_login', 'credential', 'environment'])

/**
 * How a logged-in CLI is logged in, as parts: a known method in words, the name of a login variable as code (Codex's
 * `CODEX_API_KEY`, a provider variable of Pi or OpenCode), Pi's provider by its name, anything else as the core sent it
 * (Claude Code's `authMethod`). Never a value: the core sends names only. Null when there is nothing to say.
 */
export function cliMethodParts(t: T, c: AgentCliState): CodePart[] | null {
  if (c.login !== 'logged_in' || !c.method || c.method === 'other') return null
  const words = c.method
    .split(',')
    .filter(Boolean)
    .map((m): CodePart[] => {
      if (METHODS.has(m)) return [{ text: t(`agent.cliMethod.${m}`) }]
      if (/^[A-Z][A-Z0-9_]*$/.test(m)) return codeParts(t, 'agent.cliMethod.variable', { name: m })
      if (c.cli === 'pi') return codeParts(t, 'agent.cliMethod.provider', {}, { name: m })
      return [{ text: m }]
    })
  return words.flatMap((w, i) => (i ? [{ text: ', ' }, ...w] : w))
}

/** The state with the login method when there is one: "Logged in: ChatGPT account", "Not installed". */
export function cliStateParts(t: T, c: AgentCliState): CodePart[] {
  const method = cliMethodParts(t, c)
  return method ? [{ text: `${cliStateText(t, c)}: ` }, ...method] : [{ text: cliStateText(t, c) }]
}

/**
 * What to do about a state that refuses a launch (for OpenCode: that limits it to the free models), as one sentence with
 * its literal (a command or a path) as a code part. Null when nothing needs doing. `cli` may be missing where only the
 * command is known (a refusal's data): the command names the CLI then.
 */
export function cliAdvice(
  t: T,
  c: { cli?: string; command?: string | null; installed: boolean; outside_path?: string | null; login?: string | null; login_command?: string | null },
): CodePart[] | null {
  const cli = c.cli ?? c.command ?? undefined
  if (!c.installed && c.outside_path) return codeParts(t, 'agent.cliAdvice.outside', { path: c.outside_path })
  if (!c.installed) return codeParts(t, 'agent.cliAdvice.missing', { path: '~/.local/bin' })
  if (c.login !== 'not_logged_in' || !c.login_command) return null
  if (cli === 'opencode') return codeParts(t, 'agent.cliAdvice.loginOpencode', { command: c.login_command })
  if (cli === 'pi') return codeParts(t, 'agent.cliAdvice.loginPi', { command: c.login_command, inside: '/login' })
  return codeParts(t, 'agent.cliAdvice.login', { command: c.login_command })
}
