// The agent CLIs of the PartnerIT core in use (the core's command `agent_clis`): whether each one is installed and
// logged in under the core's account. Read when a view that shows them opens, not at the
// window's start: some CLIs ask their provider. The words say "on the core's computer",
// which is this computer only for the local core: a CLI is installed and logged in where the core runs.
import { computed, reactive, ref, watch } from 'vue'
import { api, type AgentCli, type AgentCliState, type AgentDirectoryCheck } from './api'
import { codeParts, type CodePart } from './code-parts.ts'
import { cursorOnly, refusalTexts } from './launch-texts.ts'
import { app } from './state'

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
export const AGENT_CLIS: readonly AgentCli[] = ['claude', 'copilot', 'codex', 'opencode', 'pi', 'grok', 'antigravity']

/**
 * The CLI and directory last chosen in the Start agent dialog. A start that the core accepted is kept by the window for its
 * core (`rememberAgentChoice`), so after a restart, and when another core comes into use, the choice of that core is here
 * again (Claude Code and an empty directory when there is none). An empty directory is the
 * shared `PartnerIT` folder in the home of the core's account, which the core creates at the launch; `~` is that home
 * (the core resolves both). "Ask an agent to find it" starts a new agent with the same choice (ask-agent.ts).
 */
export const agentChoice = { cli: ref<AgentCli>('claude'), directory: ref('') }

/** The workspace chosen in the Start agent dialog while it is open ('': none): an empty directory is a folder of its own there. */
export const agentWorkspace = ref('')

/**
 * What is known of the choice above on the core in use. `remembered`: it is of an earlier start there, and not the
 * default. `directory` is what the core found when asked (`checkAgentChoice`): null until then, or when it did not answer.
 */
export const agentMemory = reactive({ core: null as string | null, remembered: false, checked: null as (AgentDirectoryCheck & { typed: string }) | null })

/** The core's answer about the directory, as long as it is about the one now chosen. */
export const agentDirectoryState = computed(() => (agentMemory.checked?.typed === agentChoice.directory.value.trim() ? agentMemory.checked : null))

/** Whether a start with the choice would fail, as far as the window knows: a CLI that cannot run there, is not installed or not logged in, a
 *  directory that has gone. `null`: nothing is known against it. The start is still offered; the core decides. */
export const agentChoiceProblem = computed((): 'cli' | 'directory' | null => {
  const state = agentClis.list?.find((s) => s.cli === agentChoice.cli.value)
  if (state && cliTone(state) === 'warning') return 'cli'
  const d = agentDirectoryState.value
  return d && d.state !== 'ok' && d.state !== 'new' ? 'directory' : null
})

/** Asks the core whether the chosen CLI and directory are still there. Never fails: without an answer nothing is said. */
export async function checkAgentChoice(): Promise<void> {
  await Promise.all([readAgentClis(), checkAgentDirectory()])
}

/** The directory's part alone: while it is typed, the CLIs are not read again. */
export async function checkAgentDirectory(): Promise<void> {
  const core = app.state?.active_core ?? null
  const typed = agentChoice.directory.value.trim()
  const found = await api.agentDirectoryCheck(typed, core, agentWorkspace.value || undefined).catch(() => null)
  if (core === (app.state?.active_core ?? null)) agentMemory.checked = found && { ...found, typed }
}

/** Keeps a start that the core accepted. A failed write only means that it is chosen again after a restart. */
export async function rememberAgentChoice(core: string | null, cli: AgentCli, directory: string): Promise<void> {
  if (!core) return
  if (core === agentMemory.core) agentMemory.remembered = true
  await api.agentChoiceSet(core, cli, directory).catch(() => {})
}

/** Puts the choice of `core` in place of the one of the core in use before. */
async function useAgentChoice(core: string | null): Promise<void> {
  Object.assign(agentMemory, { core, remembered: false, checked: null })
  const kept = core ? await api.agentChoice(core).catch(() => null) : null
  if (agentMemory.core !== core) return
  const cli = AGENT_CLIS.find((c) => c === kept?.cli)
  agentMemory.remembered = Boolean(kept && cli)
  agentChoice.cli.value = cli ?? 'claude'
  agentChoice.directory.value = (cli && kept?.directory) || ''
}
watch(() => app.state?.active_core ?? null, (core) => void useAgentChoice(core), { immediate: true })

/**
 * Where an empty directory leads on the core in use (the core's command `agent_default_directory`, read-only): its path
 * in the core's own notation and whether it exists yet. `path` is null until read, and stays null when the core could
 * not say (no home for its account, a link that went away): the words then name the folder without its path.
 */
export const agentDefault = reactive({ path: null as string | null, exists: true, core: null as string | null })

let defaultAsked = 0
/** `workspace`: an agent of a workspace has a shared folder of its own there. */
export async function readAgentDefaultDirectory(core: string | null, workspace?: string): Promise<void> {
  const mine = ++defaultAsked
  const d = await api.agentDefaultDirectory(undefined, workspace).catch(() => null)
  // Another workspace was chosen meanwhile.
  if (mine === defaultAsked) Object.assign(agentDefault, { path: d?.path ?? null, exists: d?.exists ?? true, core })
}

// An empty directory is another folder in each workspace.
watch(agentWorkspace, () => agentMemory.checked && void checkAgentDirectory())

/**
 * OpenCode without a connected provider is launched anyway, on OpenCode's free models (the core's `launchable`; owner's
 * decision 2026-12-15), so its "not logged in" is not a refusal.
 */
export const runsWithoutLogin = (c: { cli?: string; login?: string | null }): boolean => c.cli === 'opencode' && c.login === 'not_logged_in'

/** The state in two or three words: "Logged in", "Not logged in", "Not installed", "Login state unknown". */
export function cliStateText(t: T, c: AgentCliState): string {
  if (c.unavailable) return t('agent.cliState.unavailable')
  if (!c.installed) return t(c.outside_path ? 'agent.cliState.outsidePath' : 'agent.cliState.missing')
  if (runsWithoutLogin(c)) return t('agent.cliState.freeOnly')
  if (c.login === 'logged_in') return t('agent.cliState.loggedIn')
  if (c.login === 'not_logged_in') return t('agent.cliState.notLoggedIn')
  return t('agent.cliState.unknown')
}

/** A state that refuses a launch needs attention; a state that could not be read does not refuse it. */
export function cliTone(c: AgentCliState): 'success' | 'warning' | 'neutral' {
  if (c.unavailable || !c.installed || (c.login === 'not_logged_in' && !runsWithoutLogin(c))) return 'warning'
  return c.login === 'logged_in' ? 'success' : 'neutral'
}

/** The login methods the core names in words (`method`, crates/agents/src/cli_state.rs); others are shown as sent. */
const METHODS = new Set(['chatgpt', 'api_key', 'access_token', 'oauth', 'stored_login', 'credential', 'environment', 'custom_model', 'account', 'gateway'])

/**
 * How a logged-in CLI is logged in, as parts: a known method in words, the name of a login variable as code (Codex's
 * `CODEX_API_KEY`, a provider variable of Pi, OpenCode or Grok Build), Pi's provider by its name, anything else as the core sent it
 * (Claude Code's `authMethod`). Never a value: the core sends names only. Null when there is nothing to say.
 */
export function cliMethodParts(t: T, c: AgentCliState): CodePart[] | null {
  if (c.unavailable || c.login !== 'logged_in' || !c.method || c.method === 'other') return null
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

/** A path as Windows writes it. */
const windowsPath = (path: string | null | undefined): boolean => Boolean(path?.includes('\\'))

/** The core in use runs on Windows, as far as the paths it sent tell. */
const onWindows = (): boolean => windowsPath(agentDefault.path) || (agentClis.list ?? []).some((c) => windowsPath(c.program ?? c.outside_path))

/**
 * What to do about a state that refuses a launch (for OpenCode: that limits it to the free models), as one sentence with
 * its literal (a command or a path) as a code part. Null when nothing needs doing. `cli` may be missing where only the
 * command is known (a refusal's data): the command names the CLI then.
 */
export function cliAdvice(
  t: T,
  c: { cli?: string; command?: string | null; installed: boolean; outside_path?: string | null; login?: string | null; login_command?: string | null; detail?: string | null },
): CodePart[] | null {
  const cli = c.cli ?? c.command ?? undefined
  if (!c.installed && c.outside_path) return codeParts(t, `agent.cliAdvice.${windowsPath(c.outside_path) ? 'outsideWindows' : 'outside'}`, { path: c.outside_path })
  // Grok Build is missing, but the program it replaced is there.
  const older = c.installed ? null : cursorOnly(c.detail)
  if (older) return codeParts(t, 'agent.cliAdvice.cursorOnly', older)
  // A login shell and its profile are no words of Windows, where the account's environment variables decide.
  if (!c.installed) return onWindows() ? codeParts(t, 'agent.cliAdvice.missingWindows', {}) : codeParts(t, 'agent.cliAdvice.missing', { path: '~/.local/bin' })
  if (c.login !== 'not_logged_in' || !c.login_command) return null
  if (cli === 'opencode') return codeParts(t, 'agent.cliAdvice.loginOpencode', { command: c.login_command })
  if (cli === 'pi') return codeParts(t, 'agent.cliAdvice.loginPi', { command: c.login_command, inside: '/login' })
  return codeParts(t, 'agent.cliAdvice.login', { command: c.login_command })
}

/** Why the core would refuse to start this CLI, and what to do: that it cannot run there at all comes before whether it is
 *  installed or logged in. Null when nothing is known against it. */
export function cliRefusal(t: T, c: AgentCliState): { text: string; fix: CodePart[] } | null {
  if (cliTone(c) !== 'warning') return null
  if (c.unavailable) return refusalTexts(t, c.unavailable) ?? { text: c.unavailable, fix: [] }
  // The row of the same CLI says "Outside the core's search path": not that it is missing.
  return { text: t(`agent.start.${c.installed ? 'notLoggedIn' : c.outside_path ? 'outsidePath' : 'notInstalled'}`, { cli: t(`agent.cli.${c.cli}`) }), fix: cliAdvice(t, c) ?? [] }
}

/** Why a start with the choice would fail, in words, with what to do: the start screen and the Start agent dialog say it
 *  the same way. Null when nothing is known against it. */
export function agentProblemParts(t: T, about: 'cli' | 'directory' | null = agentChoiceProblem.value): CodePart[] | null {
  if (about === 'cli') {
    const state = agentClis.list?.find((s) => s.cli === agentChoice.cli.value)
    const refusal = state && cliRefusal(t, state)
    return refusal ? [{ text: `${refusal.text} ` }, ...refusal.fix] : null
  }
  const d = agentDirectoryState.value
  if (about !== 'directory' || !d || d.state === 'ok' || d.state === 'new') return null
  return codeParts(t, `agent.start.directoryProblem.${d.state}`, { path: d.path || d.typed, home: '~' })
}
