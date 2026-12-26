// The texts an agent launch's preparation sends in English (crates/agents, crates/services/src/agents.rs): the launch
// warnings (`launch_warnings`, the `agent_launch_warnings` audit record) and the refusals that come as
// `agent_start_failed` with the reason in `detail`. The backend has no code for them, so the page knows each text by its
// fixed words and says it from the catalogue (`agent.warning.*`, `agent.refusal.*`), with the paths and names it carries
// shown as code. A text the page does not know is shown as the backend wrote it. scripts/check-launch-texts.mjs reads
// the Rust sources and fails when one of their texts is not known here, so a changed backend text cannot fall back to
// English unnoticed. No imports except the dependency-free code-parts.ts: that check runs this file under Node.
import { codeParts, type CodePart } from './code-parts.ts'

type T = (key: string, named?: Record<string, unknown>) => string

/** Several literals one after another, each as code. */
const listed = (texts: string[]): CodePart[] => texts.flatMap((f, i) => (i ? [{ text: ', ' }, { text: f, code: true }] : [{ text: f, code: true }]))

/** The captured parts shown as code; every other capture is put in as words. */
const LITERALS = new Set(['path', 'name', 'action', 'resource', 'view', 'command', 'mark', 'settings'])

/** Files one after another in a text, "/a/b.json, /c/d.json": each is shown as code of its own. */
const FILES_BETWEEN = /, (?=\/)/

/**
 * What a project brings that Grok Build turns on only in a trusted folder: each reason of the warning `grokTrust` and its
 * entry (`agent.grokBrings.*`). All but the first are followed by the file, "hooks (/path)".
 */
const BRINGS: [string, string][] = [
  ['hooks or language servers of its own', 'ownHooks'],
  ['hooks', 'hooks'],
  ["variables for the agent's shell commands", 'variables'],
  ['rules that let tools run without a question', 'rules'],
  ['settings that PartnerIT cannot read', 'unreadable'],
  ['language servers', 'servers'],
  ['other settings of Grok Build', 'other'],
  ['more folders than PartnerIT looks through in 2 seconds, or more than 100,000', 'more'],
]

/** Each warning: its words (anchored, the variable parts captured by name) and its catalogue entry. */
const WARNINGS: [RegExp, string][] = [
  // Claude Code (crates/agents/src/lib.rs)
  [/^your Claude Code settings file (?<path>.+) could not be read, so plugins and MCP servers the project brings are turned off even where you chose them$/s, 'claudeSettingsUnread'],
  [/^the project settings file (?<path>.+) could not be read, so its plugins are not turned off; Claude Code may load them$/s, 'claudeProjectSettingsUnread'],
  [/^your Claude Code settings turn off all hooks \(disableAllHooks\), the application's guard hooks included, so the launch is not guarded$/s, 'claudeHooksOff'],
  [/^the project defines an MCP server named (?<name>.+), like PartnerIT's own; it is turned off in this launch$/s, 'mcpOtherCase'],
  // Copilot CLI (crates/agents/src/lib.rs)
  [/^the project brings files that Copilot CLI may run code from \((?<files>.+)\), so PartnerIT does not mark this folder as trusted; Copilot CLI asks you, unless you trusted the folder before\. Look at these files before you answer "Yes"$/s, 'copilotProjectCode'],
  [/^the Copilot config\.json at (?<path>.+) could not be read as JSON, so the working directory is not pre-trusted; Copilot will ask whether to trust it$/s, 'copilotConfigUnread'],
  [/^the project defines an MCP server named like your own server (?<name>.+); both are turned off in this launch$/s, 'copilotMcpClash'],
  [/^the project settings file (?<path>.+) turns off all hooks \(disableAllHooks\), and Copilot CLI has no launch setting that outranks it: in a folder Copilot trusts, the application's guard hooks do not run and the launch is not guarded$/s, 'copilotHooksOff'],
  [/^your Copilot hook file (?<path>.+) has the name of the application's own hook file and is not loaded in this launch$/s, 'copilotHookFileName'],
  // Codex CLI (crates/agents/src/codex.rs)
  [/^your Codex config\.toml at (?<path>.+) could not be read as TOML, so this launch runs without your Codex settings$/s, 'codexConfigUnread'],
  [/^your Codex MCP server named (?<name>.+) is replaced in this launch by the application's own server of that name$/s, 'codexMcpReplaced'],
  [/^your Codex rules file (?<path>.+) has the name of the application's own rules file and is not loaded in this launch$/s, 'codexRulesFileName'],
  [/^the project's Codex configuration defines MCP servers \((?<servers>.+)\); they are turned off in this launch$/s, 'codexProjectServers'],
  [/^the MCP server (?<name>.+) has a url in one Codex configuration and a command in another/s, 'codexServerBoth'],
  // OpenCode (crates/agents/src/opencode.rs and opencode_project.rs)
  [/^your OpenCode configuration file (?<path>.+) could not be read \((?<why>.*)\), so this launch runs without it$/s, 'opencodeConfigUnread'],
  [/^this launch leaves out settings of the project's OpenCode configuration file (?<path>.+?), because they can start programs or change what PartnerIT's guards see: (?<settings>.+)$/s, 'opencodeSettingsOut'],
  [/^this launch leaves out (?<path>.+) of the project, because OpenCode could run code from it$/s, 'opencodeFileOut'],
  [/^this launch leaves out (?<files>.+?)(?:; (?<more>\d+) more like these)? of the project, because files with credentials and Git's own are not given to an agent$/s, 'opencodeCredentials'],
  [/^PartnerIT hid what looks like a secret in what this launch gives the agent of (?<files>.+); remove it from the project$/s, 'opencodeHidden'],
  [/^this launch leaves out (?<files>.+) of the project, because PartnerIT could not check what is there \((?<why>.*)\)$/s, 'opencodeNotChecked'],
  [/^this launch does not use OpenCode's files above the project \((?<files>.+)\), because they do not belong to it$/s, 'opencodeAbove'],
  [/^this launch does not use these instructions of your OpenCode configuration, because PartnerIT cannot look for them in the project: (?<files>.+)$/s, 'opencodeInstructionsOut'],
  // Pi (crates/agents/src/pi.rs)
  [/^your Pi settings file (?<path>.+) could not be read \((?<why>.*)\), so this launch runs without your Pi settings$/s, 'piSettingsUnread'],
  [/^your Pi MCP file (?<path>.+) defines a server named (?<name>.+), which would replace the application's own server; it is left out of this launch$/s, 'piMcpReplaced'],
  [/^your Pi MCP file (?<path>.+) could not be read \((?<why>.*)\), so your own MCP servers are not loaded in this launch$/s, 'piMcpUnread'],
  // Grok Build (crates/agents/src/grok.rs). A clash with the user's own MCP server has Copilot's words above.
  [/^your Grok Build file (?<path>.+) could not be read as TOML, so this launch runs without it$/s, 'grokFileUnread'],
  [/^hooks that you turned off in Grok Build's (?<view>\/hooks) view run in this launch, because the list of them names places in your own Grok home$/s, 'grokDisabledHooks'],
  [/^your Grok Build MCP server named (?<name>.+) is replaced in this launch by the application's own server of that name$/s, 'grokMcpReplaced'],
  [/^an MCP server of yours that needs a login in the browser asks for it again in this launch, also when you are logged in to it in your own Grok Build, and the login lasts for this launch only \((?<servers>.*)\)$/s, 'grokMcpLogin'],
  [/^the project brings (?<brings>.*), so Grok Build may ask whether you trust the folder; its answer "Yes" also turns on what the project brings$/s, 'grokTrust'],
  [/^you did not trust this folder in your own Grok Build, so it asks you again; without "Yes" the agent does not start$/s, 'grokUntrusted'],
  [/^this Grok Build is another build than the one PartnerIT was tested with \(`(?<command>grok --version)` does not say "(?<mark>\[unified\])"\); its monitor tool is turned off$/s, 'grokOtherBuild'],
  // Antigravity CLI (crates/agents/src/antigravity.rs). A clash of the project's MCP server with the user's own has Copilot's words above.
  [/^this is Antigravity CLI (?<version>\S+), and PartnerIT was tested with (?<known>[\d., ]+); a version may treat a guard hook that fails in another way, so watch what the agent does$/s, 'antigravityVersion'],
  [/^your Antigravity CLI settings file (?<path>.+) could not be read, so your allow rules and your permission mode do not apply in this launch$/s, 'antigravitySettingsUnread'],
  [/^your allow rules for shell commands do not apply in this launch, so Antigravity CLI asks about commands that it did not ask about before$/s, 'antigravityAllowRules'],
  [/^your Antigravity CLI mode \((?<modes>.*)\) does not apply in this launch, so Antigravity CLI asks about actions that it did not ask about before$/s, 'antigravityMode'],
  [/^the project's MCP servers \((?<servers>.*)\) are off in this launch, so the agent does not have their tools$/s, 'antigravityServersOff'],
  [/^the project brings files for Antigravity CLI \((?<files>.*)\), so it asks whether you trust the folder; its answer "Yes" also turns on what the project brings$/s, 'antigravityTrust'],
  [/^the project has files for Antigravity CLI \((?<files>.*)\), so it asks whether you trust the folder; its answer "Yes" turns on none of them$/s, 'antigravityTrustNothing'],
  [/^PartnerIT could not read (?<files>.+), so it does not know which hooks, plugins, agents or MCP servers Antigravity CLI loads from there$/s, 'antigravityUnread'],
  [/^an agent that you choose in Antigravity CLI from one of these files runs without the application's guard hooks \((?<files>.*)\)$/s, 'antigravityUnhooked'],
  [/^the project defines a hook group named like your own group (?<name>.+); both are turned off in this launch$/s, 'antigravityGroupClash'],
  [/^a hook that is not PartnerIT's also decides about tool calls \((?<files>.*)\); when it approves commands, Antigravity CLI does not ask you about them, and nothing else stops a command if a guard hook fails$/s, 'antigravityForeignHook'],
  [/^Antigravity CLI has rules outside your settings file that allow shell commands \(`(?<command>\/permissions)` lists them\), so its own question does not stop a command if a guard hook fails$/s, 'antigravityRules'],
  // Every CLI: no display for programs with a window (crates/services/src/display.rs `GraphicalEnv::warning`)
  [/^programs with a graphical interface cannot be shown: (?<detail>.*)$/s, 'noDisplay'],
]

/** The refusals of a launch (`agent_start_failed`'s `detail`), crates/agents/src/lib.rs, codex.rs, opencode_project.rs, grok.rs and antigravity.rs. */
const REFUSALS: [RegExp, string][] = [
  [/^your Codex login is kept in the system keyring \(cli_auth_credentials_store\), which a launch cannot reach/s, 'codexKeyring'],
  [/^Codex would not run the application's guard hooks \((?<problems>.*?)\), and it skips such hooks without a word.*?\(Codex CLI (?<version>[^)]+)\);.*?turns it off\.(?: Codex said: (?<notes>.*))?$/s, 'codexHooks'],
  [/^the launch was refused because PartnerIT could not check that Codex will run its guard hooks: (?<why>.*)\. Check that Codex CLI is installed and works/s, 'codexHookCheck'],
  [/^the project's (?<path>.+) defines an MCP server named (?<name>\S+), which is the name of PartnerIT's own, so PartnerIT does not start Codex CLI here/s, 'codexMcpTaken'],
  [/^the project defines an MCP server named (?<name>\S+), which is the name of PartnerIT's own, so PartnerIT does not start (?<cli>Claude Code|Copilot CLI) here/s, 'mcpTaken'],
  [/^the project defines an MCP server named (?<name>.+), like PartnerIT's own, and Copilot CLI cannot turn off only that one.*project's (?<file>\S+), (?<other>\S+) or (?<third>\S+)$/s, 'copilotMcpTaken'],
  [/^the project's MCP configuration could not be read \((?<files>.+)\), so PartnerIT cannot tell which servers it would start, and does not start (?<cli>.+) here; correct the file or remove it$/s, 'projectMcpUnread'],
  [/^the project's OpenCode configuration file (?<path>.+) could not be read \((?<why>.*?)\), so PartnerIT cannot tell what it would turn on/s, 'opencodeProjectUnread'],
  [/^the project's OpenCode configuration is too large for a launch from PartnerIT.* in (?<directory>\S+)$/s, 'opencodeProjectTooLarge'],
  [/^a policy of your organisation \((?<setting>allow_managed_hooks_only), in (?<place>.+?)\) lets Grok Build run only the organisation's own hooks/s, 'grokPolicy'],
  [/^(?<place>.+) defines an MCP server named (?<name>\S+), which Grok Build would use instead of the application's own server/s, 'grokMcpTaken'],
  [/^Grok Build does not list the application's MCP server/s, 'grokNoTools'],
  [/^Grok Build would not run the application's guard hooks \((?<problems>.*?)\), so the agent would not be guarded.*\(grok (?<version>[^)]+)\)$/s, 'grokHooks'],
  [/^the launch was refused because PartnerIT could not check that Grok Build will run its guard hooks: (?<why>.*)\. Check that Grok Build is installed and works \(`grok --version`; (?<needed>\S+) or newer\)/s, 'grokCheck'],
  [/^Antigravity CLI cannot be started by PartnerIT on Windows/s, 'antigravityWindows'],
  [/^the variable (?<variable>AGY_ADC_AUTH) makes Antigravity CLI log in with Google Cloud default credentials.*log in with `(?<command>agy login)`/s, 'antigravityAdc'],
  [/^your own Antigravity CLI configuration \((?<place>[^)]+)\) defines an MCP server named (?<name>\S+), which would take the place/s, 'antigravityMcpTaken'],
  [/^the project defines an MCP server named (?<name>\S+), which would take the place/s, 'antigravityMcpTaken'],
  [/^the project brings a plugin \((?<path>.+)\), which Antigravity CLI would load without asking/s, 'antigravityPlugin'],
  [/^the project's file (?<path>.+) could not be read, so PartnerIT does not know what Antigravity CLI would load/s, 'antigravityUnread'],
  [/^Antigravity CLI would run the hooks of (?<path>.+) without asking in print mode, and PartnerIT did not switch them off/s, 'antigravityUnknownHooks'],
  [/^the application's guard hooks are switched off in (?<path>.+), so the agent would not be guarded; the launch was refused/s, 'antigravityHooksOff'],
  [/^Antigravity CLI does not list the application's guard hooks as PartnerIT wrote them/s, 'antigravityHooks'],
  [/^Antigravity CLI does not list the application's plugin that checks your prompts.*\(`(?<setting>pluginsDisabled)`\)$/s, 'antigravityPrompts'],
  [/^a hook group in (?<path>.+) runs after the application's guard hooks and could change a command after the check/s, 'antigravityLaterGroup'],
  [/^the launch was refused because PartnerIT could not check that Antigravity CLI will run its guard hooks: (?<why>.*)\. Check that Antigravity CLI is installed, works and is logged in \(`agy --version`, (?<needed>\S+) or newer; `agy login --status`\)/s, 'antigravityCheck'],
]

/** Why Grok Build could not be asked about itself (the `why` of `grokCheck`). The first two have a refusal of their own. */
const GROK_WHYS: [RegExp, string][] = [
  [/^this is Grok Build (?<version>\S+), and PartnerIT needs (?<needed>\S+) or newer$/s, 'version'],
  [/^the working directory (?<directory>.+) does not exist$/s, 'directory'],
  [/^`(?<command>grok [^`]+)` could not be run \((?<detail>.*)\)$/s, 'notRun'],
  [/^`(?<command>grok [^`]+)` gave no list of hooks$/s, 'noHooks'],
  [/^`(?<command>grok [^`]+)` gave no version$/s, 'noVersion'],
]

/** Why Antigravity CLI could not be asked about itself (the `why` of `antigravityCheck`). The first two have a refusal of their own. */
const ANTIGRAVITY_WHYS: [RegExp, string][] = [
  [/^this is Antigravity CLI (?<version>\S+), and PartnerIT needs (?<needed>\S+) or newer$/s, 'version'],
  [/^the working directory (?<directory>.+) does not exist$/s, 'directory'],
  [/^`(?<command>agy [^`]+)` could not be run \((?<detail>.*)\)$/s, 'notRun'],
  [/^`(?<command>agy [^`]+)` gave no list$/s, 'noList'],
  [/^`(?<command>agy [^`]+)` gave no version$/s, 'noVersion'],
]

/** The detail of a missing Grok Build when only the older Cursor CLI is there (`CURSOR_AGENT_ONLY`, crates/agents/src/cli_state.rs). */
const CURSOR_ONLY = /^only the older Cursor CLI \((?<old>[^)]+)\) is installed; `(?<command>[^`]+)` replaces it with grok$/s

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

/** Which of the known reasons a `grokCheck` refusal gives, or null. */
export const grokWhyKey = (detail: string): string | null => match(GROK_WHYS, match(REFUSALS, detail)?.groups.why ?? '')?.key ?? null

/** Which of the known reasons an `antigravityCheck` refusal gives, or null. */
export const antigravityWhyKey = (detail: string): string | null => match(ANTIGRAVITY_WHYS, match(REFUSALS, detail)?.groups.why ?? '')?.key ?? null

/** The older Cursor CLI and the command that replaces it with Grok Build, from the detail of a missing CLI; null for any other. */
export const cursorOnly = (detail: string | null | undefined): { old: string; command: string } | null => {
  const g = detail ? CURSOR_ONLY.exec(detail)?.groups : undefined
  return g ? { old: g.old, command: g.command } : null
}

/** One reason of `grokTrust` as its entry and its file; null for one the page does not know. */
export function grokBringsKey(reason: string): { key: string; path: string | null } | null {
  for (const [words, key] of BRINGS) {
    if (key === 'ownHooks' ? reason === words : reason.startsWith(`${words} (`) && reason.endsWith(')'))
      return { key, path: key === 'ownHooks' ? null : reason.slice(words.length + 2, -1) }
  }
  return null
}

/** The reasons of `grokTrust`, separated by commas in the text. A file's path may hold a comma too, so only a comma before a
 *  known reason separates. */
function brings(t: T, text: string): CodePart[] {
  const next = BRINGS.map(([words, key]) => (key === 'ownHooks' ? words : `${words} \\(`)).join('|')
  return text.split(new RegExp(`, (?=${next})`)).flatMap((reason, i) => {
    const known = grokBringsKey(reason)
    const parts = known ? codeParts(t, `agent.grokBrings.${known.key}`, known.path === null ? {} : { path: known.path }) : [{ text: reason }]
    return i ? [{ text: '; ' }, ...parts] : parts
  })
}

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
  // The reasons are sentences' parts of their own, with paths in them: they take the place of one literal.
  if (m.key === 'grokTrust') return codeParts(t, 'agent.warning.grokTrust', { brings: '' }).flatMap((p) => (p.code ? brings(t, named.brings) : [p]))
  // A list can be long: each setting is code of its own, so a line breaks between them.
  if (literals.settings) return codeParts(t, `agent.warning.${m.key}`, literals, named).flatMap((p) => (p.code && p.text === literals.settings ? listed(literals.settings.split(', ')) : [p]))
  // A list the backend cut off says how many more there are.
  const parts = codeParts(t, `agent.warning.${m.key}${named.more === undefined ? '' : 'More'}`, named.files === undefined ? literals : { ...literals, files: named.files }, named)
  if (named.files === undefined) return parts
  return parts.flatMap((p) => (p.code && p.text === named.files ? listed(named.files.split(FILES_BETWEEN)) : [p]))
}

/** The grok the checks of the application were made with, where the refusal does not name it (`MIN_VERSION`, grok.rs). */
export const GROK_KNOWN = '2.0.25'

/** The oldest version of Antigravity CLI that starts, where the refusal does not name it (the first of `TESTED_VERSIONS`, antigravity.rs). */
export const ANTIGRAVITY_KNOWN = '1.6.3'

/** A place the backend names is a file's path, or words of its own ("its managed settings", "another configuration"). */
const isPath = (place: string): boolean => /^(?:[/~\\]|[A-Za-z]:)/.test(place)

/**
 * A refusal of a launch: the sentence that takes the place of "The agent could not be started: …", and what to do, as
 * parts (literals as code). Null for a detail the page does not know (the generic error shows it).
 */
export function refusalTexts(t: T, detail: string): { text: string; fix: CodePart[] } | null {
  // Codex CLI: the servers it may refuse the whole configuration for, said after the refusal.
  const [said = '', cause] = detail.split(' The cause may be this: ')
  if (cause !== undefined) {
    const shown = refusalTexts(t, said)
    const parts = cause.split('; the MCP server ').flatMap((c, i) => [{ text: ' ' }, ...warningParts(t, i ? `the MCP server ${c}` : c)])
    return shown && { text: shown.text, fix: [...shown.fix, ...parts] }
  }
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
    case 'codexMcpTaken':
      return { text: t('agent.refusal.codexMcpTaken', { name: g.name }), fix: codeParts(t, 'agent.refusal.codexMcpTakenFix', { path: g.path }) }
    case 'mcpTaken':
      return { text: t('agent.refusal.mcpTaken', { name: g.name }), fix: codeParts(t, 'agent.refusal.mcpTakenFix', { file: g.cli === 'Claude Code' ? '.mcp.json' : '.mcp.json, .github/mcp.json' }) }
    case 'copilotMcpTaken':
      return { text: t('agent.refusal.copilotMcpTaken', { name: g.name }), fix: codeParts(t, 'agent.refusal.copilotMcpTakenFix', { file: g.file, other: g.other, third: g.third }) }
    case 'projectMcpUnread': {
      const files = g.files.split(FILES_BETWEEN)
      const fix = codeParts(t, `agent.refusal.projectMcpUnreadFix${files.length > 1 ? 'Several' : ''}`, { path: g.files })
      return { text: t('agent.refusal.projectMcpUnread', { cli: g.cli }), fix: fix.flatMap((p) => (p.code ? listed(files) : [p])) }
    }
    case 'opencodeProjectUnread':
      return { text: t('agent.refusal.opencodeProjectUnread', { why: g.why }), fix: codeParts(t, 'agent.refusal.opencodeProjectUnreadFix', { path: g.path }) }
    case 'opencodeProjectTooLarge':
      return { text: t('agent.refusal.opencodeProjectTooLarge'), fix: codeParts(t, 'agent.refusal.opencodeProjectTooLargeFix', { directory: g.directory }) }
    case 'grokPolicy': {
      const known = isPath(g.place)
      return { text: t('agent.refusal.grokPolicy'), fix: codeParts(t, `agent.refusal.grokPolicyFix${known ? '' : 'Anywhere'}`, { setting: g.setting, file: g.place }) }
    }
    case 'grokMcpTaken': {
      const known = isPath(g.place)
      return { text: t('agent.refusal.grokMcpTaken', { name: g.name }), fix: codeParts(t, `agent.refusal.grokMcpTakenFix${known ? '' : 'Anywhere'}`, { file: g.place }) }
    }
    case 'grokNoTools':
      return { text: t('agent.refusal.grokNoTools'), fix: codeParts(t, 'agent.refusal.grokHooksFix', { command: 'grok --version' }, { version: GROK_KNOWN }) }
    case 'grokHooks':
      return { text: t('agent.refusal.grokHooks', { problems: g.problems }), fix: codeParts(t, 'agent.refusal.grokHooksFix', { command: 'grok --version' }, { version: g.version }) }
    case 'grokCheck': {
      const why = match(GROK_WHYS, g.why)
      if (why?.key === 'version') return { text: t('agent.refusal.grokVersion', why.groups), fix: codeParts(t, 'agent.refusal.grokVersionFix', { command: 'grok update' }) }
      if (why?.key === 'directory') return { text: t('agent.refusal.grokDirectory', why.groups), fix: codeParts(t, 'agent.refusal.grokDirectoryFix', {}) }
      return {
        text: t('agent.refusal.grokCheck', { why: why ? t(`agent.refusal.grokWhy.${why.key}`, why.groups) : g.why }),
        fix: codeParts(t, 'agent.refusal.grokCheckFix', { command: 'grok --version' }, { needed: g.needed }),
      }
    }
    case 'antigravityWindows':
      return { text: t('agent.refusal.antigravityWindows'), fix: codeParts(t, 'agent.refusal.antigravityWindowsFix', {}) }
    case 'antigravityAdc':
      return { text: t('agent.refusal.antigravityAdc'), fix: codeParts(t, 'agent.refusal.antigravityAdcFix', { variable: g.variable, command: g.command }) }
    case 'antigravityMcpTaken':
      return {
        text: t('agent.refusal.antigravityMcpTaken', { name: g.name }),
        fix: g.place ? codeParts(t, 'agent.refusal.antigravityMcpTakenFix', { directory: g.place }) : codeParts(t, 'agent.refusal.antigravityMcpTakenFixProject', {}),
      }
    case 'antigravityPlugin':
    case 'antigravityUnknownHooks':
    case 'antigravityUnread':
    case 'antigravityHooksOff':
    case 'antigravityLaterGroup':
      return { text: t(`agent.refusal.${m.key}`), fix: codeParts(t, `agent.refusal.${m.key}Fix`, { path: g.path }) }
    case 'antigravityHooks':
      return { text: t('agent.refusal.antigravityHooks'), fix: codeParts(t, 'agent.refusal.antigravityHooksFix', { command: 'agy --version' }, { version: ANTIGRAVITY_KNOWN }) }
    case 'antigravityPrompts':
      return { text: t('agent.refusal.antigravityPrompts'), fix: codeParts(t, 'agent.refusal.antigravityPromptsFix', { setting: g.setting }) }
    case 'antigravityCheck': {
      const why = match(ANTIGRAVITY_WHYS, g.why)
      if (why?.key === 'version') return { text: t('agent.refusal.antigravityVersion', why.groups), fix: codeParts(t, 'agent.refusal.antigravityVersionFix', { command: 'agy update' }) }
      // The sentence names no CLI, so it is the one of Grok Build.
      if (why?.key === 'directory') return { text: t('agent.refusal.grokDirectory', why.groups), fix: codeParts(t, 'agent.refusal.grokDirectoryFix', {}) }
      return {
        text: t('agent.refusal.antigravityCheck', { why: why ? t(`agent.refusal.antigravityWhy.${why.key}`, why.groups) : g.why }),
        fix: codeParts(t, 'agent.refusal.antigravityCheckFix', { command: 'agy --version', login: 'agy login --status' }, { needed: g.needed }),
      }
    }
    default:
      return {
        text: t('agent.refusal.codexHookCheck', { why: g.why ?? '' }),
        fix: codeParts(t, 'agent.refusal.codexHookCheckFix', { command: 'codex --version' }),
      }
  }
}
