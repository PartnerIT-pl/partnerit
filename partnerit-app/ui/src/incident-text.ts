// An incident in words: one sentence that says what was found and where, one that says who saw it and where else it went,
// which tool did what with which file or command, and whether it calls for attention. The record never holds the secret,
// so nothing here can show one (the original lines are in IncidentEvidence.vue alone).
import type { Incident } from './api'
import { audit } from './audit'
import { countForm } from './count-form'
import { agentName, cliWords } from './who-text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** Why an output was not checked, by the rule of its incident: the end of the catalogue keys that say it; a rule of a later
 *  version gets the general words. As the server's uncheckedTexts (partnerit-server/app/utils/states.ts). */
export const uncheckedWhy = (rule: unknown): 'Large' | 'Unread' | '' =>
  rule === 'hook.unchecked.too-large' ? 'Large' : rule === 'hook.unchecked.unreadable' ? 'Unread' : ''

export const isUnchecked = (i: Incident): boolean => i.secret_type === 'unchecked'

/** The host by a name a person knows: the registry's for an id of it, "this computer" for the workstation's own screen. */
function hostWords(t: T, i: Incident): string {
  const h = i.where.host
  if (!h) return ''
  if (h === 'display') return t('incidents.thisComputer')
  return audit.places[h]?.name ?? (/^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(h) ? h.slice(0, 8) : h)
}

/** A text the person wrote in the Issues view (`VIEW_ORIGIN` of crates/services/src/issues.rs): no agent and no tool had it. */
export const inIssuesView = (i: Incident): boolean => i.route === 'user_prompt' && i.location.origin.kind === 'tool_call' && i.location.origin.tool === 'issues'

/** A text an agent gave the tool of issues (`TOOL_NAME` of crates/beads/src/tool.rs), refused before anything was run. */
const inAgentsIssue = (i: Incident): boolean => i.route === 'command' && i.location.origin.kind === 'tool_call' && i.location.origin.tool === 'bd'

/** In what it was found: a command, an output, a prompt. */
function placeKey(i: Incident): string {
  const o = i.location.origin
  if (inIssuesView(i) || inAgentsIssue(i)) return 'issue'
  if (i.route === 'user_prompt') return 'prompt'
  if (i.route === 'command') return 'command'
  if (o.kind === 'hook') return /^pre/i.test(o.event) ? 'localCall' : 'localOutput'
  if (o.kind === 'tool_call') return /_(run|exec|capture|log|wait)$/.test(o.tool) ? 'output' : 'result'
  return 'terminal'
}

/** "GitHub token in a command on web-01.example.test". */
export function whatWords(t: T, te: Te, i: Incident): string {
  if (isUnchecked(i)) {
    const key = `incidents.what.unchecked${uncheckedWhy(i.rule)}`
    return i.cli ? t(`${key}Of`, { cli: cliWords(t, te, i.cli) }) : t(key)
  }
  const kind = `registry.report.secrets.kinds.${i.secret_type}`
  const what = te(kind) ? t(kind) : t('incidents.what.secret')
  const place = t(`incidents.in.${placeKey(i)}`)
  const host = hostWords(t, i)
  return host ? t('incidents.what.onHost', { what, place, host }) : t('incidents.what.found', { what, place })
}

/** The summary incident of a result with very many secrets: how many more it stands for. Null for every other incident. */
export function moreWords(t: T, i: Incident): string | null {
  const n = i.more_secrets
  if (typeof n !== 'number' || n < 1) return null
  return t(`incidents.more.${countForm(n)}`, { n })
}

/** The agent of an incident; `null` when no conversation is recorded. */
export function agentOf(t: T, te: Te, i: Incident): string | null {
  if (!i.who.conversation) return null
  return agentName(t, te, i.cli ?? null, i.who.conversation)
}

/** A blocked message to an agent: "Not a leak" allows its value in that conversation as well (secret_prompts.rs `dismissed`). A
 *  message of Copilot CLI cannot be blocked and has reached the model. */
export const wasBlockedPrompt = (i: Incident): boolean => i.route === 'user_prompt' && !inIssuesView(i) && Boolean(i.who.conversation) && (i.reached.model === 'no' || Boolean(i.sent_with_consent))

/** What came out of a host was there before: only what was sent to a host has reached it. */
const sentToHost = (i: Incident) => i.reached.host === 'yes' && i.route !== 'tool_result'

/** "Claude Code, tab 2 saw it. It reached the host." */
export function reachWords(t: T, te: Te, i: Incident): string {
  // A text of an issue with a secret is always refused: nobody was kept from seeing it, it was not saved.
  if (inIssuesView(i)) return t('incidents.saw.refused')
  if (inAgentsIssue(i)) return `${t('incidents.saw.wrote', { agent: agentOf(t, te, i) ?? t('incidents.saw.anAgent') })} ${t('incidents.saw.refused')}`
  const agent = agentOf(t, te, i) ?? t('incidents.saw.anAgent')
  const out = [t(`incidents.saw.${i.reached.model}`, { agent })]
  if (sentToHost(i)) out.push(t('incidents.went.host'))
  if (i.reached.disk === 'yes') out.push(t('incidents.went.disk'))
  // An agent's CLI may keep what its own tool gave it, or the prompt, in the files of its session.
  else if (i.reached.disk === 'unknown') out.push(t(i.location.origin.kind === 'hook' ? 'incidents.went.maybeFiles' : 'incidents.went.maybeDisk'))
  return out.join(' ')
}

/** The secret was in what the tool was given, before it ran. */
export const beforeRun = (i: Incident): boolean => i.route === 'command' || (i.location.origin.kind === 'hook' && /^pre/i.test(i.location.origin.event))

/** "Read read the file", "tmux_ssh_run ran the command"; what became of a command with a secret comes from its record
 *  (`command`), and an older record, or a word of a later version, says only that the tool was given it. Empty when the record names neither tool nor subject.
 *  The subject's own text stands after it. */
export function didWords(t: T, i: Incident): string {
  if (inIssuesView(i) || inAgentsIssue(i)) return ''
  const tool = i.agent_tool ?? (i.location.origin.kind === 'tool_call' ? i.location.origin.tool : null)
  const kind = i.subject?.kind
  if (tool && kind !== 'file' && (i.command === 'ran' || i.command === 'held' || i.command === 'refused')) {
    // The agent's own shell ran it: PartnerIT only let it through.
    const how = i.command === 'ran' && i.location.origin.kind === 'hook' ? 'allowed' : i.command
    // What a tool typed (keys, a text) has no command for a subject.
    return t(`incidents.did.${how}.${kind ?? 'text'}`, { tool })
  }
  if (!tool) return kind ? t(`incidents.did.${kind}`) : ''
  if (!kind) return t('incidents.did.tool', { tool })
  const reads = kind === 'file' && /^(read|view|grep|read_file|notebookread)$/i.test(tool)
  return t(`incidents.did.${beforeRun(i) ? 'before' : 'after'}.${reads ? 'read' : kind}`, { tool })
}

/** Whether an open incident is marked for attention (owner's decision, docs/design/ux-decisions.md 9): a likely secret,
 *  or one that has reached something. Not what is probably an example, nor an output that was only too large to check. */
export function needsAttention(i: Incident): boolean {
  if (i.state.state !== 'open' || isUnchecked(i) || i.format === 'invalid') return false
  if (i.format === 'expired') return i.reached.model === 'yes' || i.reached.disk === 'yes' || sentToHost(i)
  return true
}
