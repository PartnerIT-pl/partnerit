// The texts an agent launch's preparation sends in English (crates/agents, crates/services/src/agents.rs): the launch
// warnings (`launch_warnings`, the `agent_launch_warnings` audit record) and the refusals that come as
// `agent_start_failed` with the reason in `detail`. The backend has no code for them, so the page knows each text by its
// fixed words and says it from the catalogue (`agent.warning.*`, `agent.refusal.*`), with the paths and names it carries
// shown as code. A text the page does not know is shown as the backend wrote it. scripts/check-launch-texts.mjs reads
// the Rust sources and fails when one of their texts is not known here, so a changed backend text cannot fall back to
// English unnoticed. No imports except the dependency-free code-parts.ts: that check runs this file under Node.
import { codeParts, type CodePart } from './code-parts.ts'

type T = (key: string, named?: Record<string, unknown>) => string

/** The captured parts shown as code; every other capture is put in as words. */
const LITERALS = new Set(['path', 'name', 'action', 'resource'])

/** Each warning: its words (anchored, the variable parts captured by name) and its catalogue entry. */
const WARNINGS: [RegExp, string][] = [
  // Claude Code (crates/agents/src/lib.rs)
  [/^your Claude Code settings file (?<path>.+) could not be read, so plugins and MCP servers the project brings are turned off even where you chose them$/s, 'claudeSettingsUnread'],
  [/^the project settings file (?<path>.+) could not be read, so its plugins are not turned off; Claude Code may load them$/s, 'claudeProjectSettingsUnread'],
  [/^the project MCP file (?<path>.+) could not be read, so its servers are not turned off; Claude Code may load them$/s, 'claudeProjectMcpUnread'],
  [/^your Claude Code settings turn off all hooks \(disableAllHooks\), the application's guard hooks included, so the launch is not guarded$/s, 'claudeHooksOff'],
  // Copilot CLI (crates/agents/src/lib.rs)
  [/^the Copilot config\.json at (?<path>.+) could not be read as JSON, so the working directory is not pre-trusted; Copilot will ask whether to trust it$/s, 'copilotConfigUnread'],
  [/^the project defines an MCP server named like your own server (?<name>.+); both are turned off in this launch$/s, 'copilotMcpClash'],
  [/^the workspace MCP file (?<path>.+) could not be read, so its servers are not turned off; Copilot may load them$/s, 'copilotWorkspaceMcpUnread'],
  [/^the project settings file (?<path>.+) turns off all hooks \(disableAllHooks\), and Copilot CLI has no launch setting that outranks it: in a folder Copilot trusts, the application's guard hooks do not run and the launch is not guarded$/s, 'copilotHooksOff'],
  [/^your Copilot hook file (?<path>.+) has the name of the application's own hook file and is not loaded in this launch$/s, 'copilotHookFileName'],
  // Codex CLI (crates/agents/src/codex.rs)
  [/^your Codex config\.toml at (?<path>.+) could not be read as TOML, so this launch runs without your Codex settings$/s, 'codexConfigUnread'],
  [/^your Codex MCP server named (?<name>.+) is replaced in this launch by the application's own server of that name$/s, 'codexMcpReplaced'],
  [/^your Codex rules file (?<path>.+) has the name of the application's own rules file and is not loaded in this launch$/s, 'codexRulesFileName'],
  // OpenCode (crates/agents/src/opencode.rs)
  [/^your OpenCode configuration file (?<path>.+) could not be read \((?<why>.*)\), so this launch runs without it$/s, 'opencodeConfigUnread'],
  [/^the project defines an MCP server named like your own OpenCode server (?<name>.+); both are turned off in this launch$/s, 'opencodeMcpClash'],
  [/^the project's OpenCode configuration file (?<path>.+) could not be read, so its MCP servers and plugins are not turned off; OpenCode may load them$/s, 'opencodeProjectConfigUnread'],
  [/^the project's OpenCode configuration file (?<path>.+) has a policy that allows (?<action>.+) for (?<resource>.+); in OpenCode a project's policies outrank the launch's, so it can bring back a plugin or MCP server the launch turns off$/s, 'opencodeAllowPolicy'],
  [/^the project's OpenCode configuration file (?<path>.+) has a policy that denies (?<action>.+) for (?<resource>.+), which would switch off the application's guard; this launch does not load the project's OpenCode configuration \(its AGENTS\.md, skills, agents and commands included\)$/s, 'opencodeDenyPolicy'],
  // Pi (crates/agents/src/pi.rs)
  [/^your Pi settings file (?<path>.+) could not be read \((?<why>.*)\), so this launch runs without your Pi settings$/s, 'piSettingsUnread'],
  [/^your Pi MCP file (?<path>.+) defines a server named (?<name>.+), which would replace the application's own server; it is left out of this launch$/s, 'piMcpReplaced'],
  [/^your Pi MCP file (?<path>.+) could not be read \((?<why>.*)\), so your own MCP servers are not loaded in this launch$/s, 'piMcpUnread'],
  // Every CLI: no display for programs with a window (crates/services/src/display.rs `GraphicalEnv::warning`)
  [/^programs with a graphical interface cannot be shown: (?<detail>.*)$/s, 'noDisplay'],
]

/** The refusals of a launch (`agent_start_failed`'s `detail`), crates/agents/src/codex.rs. */
const REFUSALS: [RegExp, string][] = [
  [/^your Codex login is kept in the system keyring \(cli_auth_credentials_store\), which a launch cannot reach/s, 'codexKeyring'],
  [/^Codex would not run the application's guard hooks \((?<problems>.*?)\), and it skips such hooks without a word.*?\(Codex CLI (?<version>[^)]+)\);.*?turns it off\.(?: Codex said: (?<notes>.*))?$/s, 'codexHooks'],
  [/^the launch was refused because PartnerIT could not check that Codex will run its guard hooks: (?<why>.*)\. Check that Codex CLI is installed and works/s, 'codexHookCheck'],
]

function match(table: [RegExp, string][], text: string): { key: string; groups: Record<string, string> } | null {
  for (const [re, key] of table) {
    const m = re.exec(text)
    if (m) return { key, groups: Object.fromEntries(Object.entries(m.groups ?? {}).filter(([, v]) => v !== undefined)) as Record<string, string> }
  }
  return null
}

/** The catalogue entry (`agent.warning.<key>`) of a warning, or null for a text the page does not know. */
export const warningKey = (text: string): string | null => match(WARNINGS, text)?.key ?? null

/** The catalogue entry (`agent.refusal.<key>`) of a refusal, or null for a text the page does not know. */
export const refusalKey = (detail: string): string | null => match(REFUSALS, detail)?.key ?? null

function split(groups: Record<string, string>): { literals: Record<string, string>; named: Record<string, string> } {
  const literals: Record<string, string> = {}
  const named: Record<string, string> = {}
  for (const [k, v] of Object.entries(groups)) (LITERALS.has(k) ? literals : named)[k] = v
  return { literals, named }
}

/** A launch warning in the user's language, its paths and names as code; an unknown one as the backend wrote it. */
export function warningParts(t: T, text: string): CodePart[] {
  const m = match(WARNINGS, text)
  if (!m) return [{ text }]
  const { literals, named } = split(m.groups)
  return codeParts(t, `agent.warning.${m.key}`, literals, named)
}

/**
 * A refusal of a launch: the sentence that takes the place of "The agent could not be started: …", and what to do, as
 * parts (literals as code). Null for a detail the page does not know (the generic error shows it).
 */
export function refusalTexts(t: T, detail: string): { text: string; fix: CodePart[] } | null {
  const m = match(REFUSALS, detail)
  if (!m) return null
  const g = m.groups
  switch (m.key) {
    case 'codexKeyring':
      return {
        text: t('agent.refusal.codexKeyring'),
        fix: codeParts(t, 'agent.refusal.codexKeyringFix', { setting: 'cli_auth_credentials_store = "file"', file: 'config.toml', variable: 'CODEX_API_KEY' }),
      }
    case 'codexHooks': {
      const fix = codeParts(t, 'agent.refusal.codexHooksFix', {}, { version: g.version ?? '' })
      if (g.notes) fix.push({ text: ` ${t('agent.refusal.codexSaid', { notes: g.notes })}` })
      return { text: t('agent.refusal.codexHooks', { problems: g.problems ?? '' }), fix }
    }
    default:
      return {
        text: t('agent.refusal.codexHookCheck', { why: g.why ?? '' }),
        fix: codeParts(t, 'agent.refusal.codexHookCheckFix', { command: 'codex --version' }),
      }
  }
}
