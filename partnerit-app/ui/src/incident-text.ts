// An incident in words: one sentence that says what was found and where, one that says who saw it and where else it went,
// and whether it calls for attention. The record holds the rule, the route and what was reached, never the secret, so
// nothing here can show one.
import type { Incident } from './api'
import { audit } from './audit'
import { cliWords } from './who-text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

export const isUnchecked = (i: Incident): boolean => i.secret_type === 'unchecked'

/** The host by a name a person knows: the registry's for an id of it, "this computer" for the workstation's own screen. */
function hostWords(t: T, i: Incident): string {
  const h = i.where.host
  if (!h) return ''
  if (h === 'display') return t('incidents.thisComputer')
  return audit.places[h]?.name ?? (/^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(h) ? h.slice(0, 8) : h)
}

/** In what it was found: a command, an output, a prompt. */
function placeKey(i: Incident): string {
  const o = i.location.origin
  if (i.route === 'user_prompt') return 'prompt'
  if (i.route === 'command') return 'command'
  if (o.kind === 'hook') return /^pre/i.test(o.event) ? 'localCall' : 'localOutput'
  if (o.kind === 'tool_call') return /_(run|exec|capture|log|wait)$/.test(o.tool) ? 'output' : 'result'
  return 'terminal'
}

/** "GitHub token in a command on web-01.example.test". */
export function whatWords(t: T, te: Te, i: Incident): string {
  if (isUnchecked(i)) return i.cli ? t('incidents.what.uncheckedOf', { cli: cliWords(t, te, i.cli) }) : t('incidents.what.unchecked')
  const kind = `registry.report.secrets.kinds.${i.secret_type}`
  const what = te(kind) ? t(kind) : t('incidents.what.secret')
  const place = t(`incidents.in.${placeKey(i)}`)
  const host = hostWords(t, i)
  return host ? t('incidents.what.onHost', { what, place, host }) : t('incidents.what.found', { what, place })
}

/** The agent of an incident; `null` when no conversation is recorded. */
export function agentOf(t: T, te: Te, i: Incident): string | null {
  if (!i.who.conversation) return null
  const id = i.who.conversation.slice(0, 8)
  return i.cli ? t('incidents.who.agent', { cli: cliWords(t, te, i.cli), id }) : t('incidents.who.agentUnknown', { id })
}

/** What came out of a host was there before: only what was sent to a host has reached it. */
const sentToHost = (i: Incident) => i.reached.host === 'yes' && i.route !== 'tool_result'

/** "Claude Code 3f2a91bc saw it. It reached the host." */
export function reachWords(t: T, te: Te, i: Incident): string {
  const agent = agentOf(t, te, i) ?? t('incidents.saw.anAgent')
  const out = [t(`incidents.saw.${i.reached.model}`, { agent })]
  if (sentToHost(i)) out.push(t('incidents.went.host'))
  if (i.reached.disk === 'yes') out.push(t('incidents.went.disk'))
  // An agent's CLI may keep what its own tool gave it, or the prompt, in the files of its session.
  else if (i.reached.disk === 'unknown') out.push(t(i.location.origin.kind === 'hook' ? 'incidents.went.maybeFiles' : 'incidents.went.maybeDisk'))
  return out.join(' ')
}

/** Whether an open incident is marked for attention (owner's decision, docs/design/ux-decisions.md 9): a likely secret,
 *  or one that has reached something. Not what is probably an example, nor an output that was only too large to check. */
export function needsAttention(i: Incident): boolean {
  if (i.state.state !== 'open' || isUnchecked(i) || i.format === 'invalid') return false
  if (i.format === 'expired') return i.reached.model === 'yes' || i.reached.disk === 'yes' || sentToHost(i)
  return true
}
