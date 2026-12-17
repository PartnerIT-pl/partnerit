// Words and marks for issues: the state of an issue (its icon, its word and its tone always go together), who made it,
// and what went wrong with a request.
import { systemWords } from './system-place'
import type { ApiError } from './api'
import { hostName } from './registry'
import { kb } from './kb'
import type { IconName } from './components/ui/Icon.vue'
import type { Actor, DbInfo, IssueRow } from './issues-api'
import { stateOf } from './issues'
import { errorText } from './text'
import { agentName, personByName } from './who-text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

const ICONS: Record<string, IconName> = { ready: 'circle', open: 'circle', in_progress: 'play', blocked: 'clock', deferred: 'pause', closed: 'check' }

export const stateIcon = (state: string): IconName => ICONS[state] ?? 'dot'
/** The state in a word; a status the window does not know is shown as the database has it. */
export const stateWord = (t: T, te: Te, state: string): string => (te(`issues.state.${state}`) ? t(`issues.state.${state}`) : state)
export const typeWord = (t: T, te: Te, type: string): string => (te(`issues.type.${type}`) ? t(`issues.type.${type}`) : type)
/** "P1": short, the same in both languages, and read out as "priority 1". */
export const priorityMark = (p: number): string => `P${p}`
export const priorityWord = (t: T, te: Te, p: number): string => (te(`issues.priority.${p}`) ? t(`issues.priority.${p}`) : priorityMark(p))

/** Where an issue belongs: its system, its group of systems, or no system. */
export function placeWord(t: T, db: DbInfo): string {
  if (db.target.kind === 'general') return t('issues.target.general')
  if (db.target.kind === 'group') return t('issues.target.group', { name: db.group ?? db.target.id ?? '' })
  return db.system ? systemWords(t, db.system) : db.prefix
}

/** The host an issue names, as the registry calls it now. */
export function hostWord(host: IssueRow['host']): string | null {
  if (!host) return null
  const row = host.host_id ? (kb.unassigned.find((h) => h.host_id === host.host_id) ?? kb.systems.flatMap((s) => s.hosts).find((h) => h.host_id === host.host_id)) : undefined
  return row ? hostName(row) : (host.name ?? host.short_id)
}

/** A person by name (the database keeps the account's id), an agent by its CLI and its tab or conversation. */
export const actorWord = (t: T, te: Te, a: Actor): string =>
  a.kind === 'agent' && a.conversation ? agentName(t, te, a.cli, a.conversation) : a.kind === 'person' ? personByName(t, a.name) : a.name

/** The state of a row, for its mark. */
export const markOf = (r: Parameters<typeof stateOf>[0]) => ({ state: stateOf(r), icon: stateIcon(stateOf(r)) })

/** The sentence for an error of an issue command. The English detail of the database's program is never shown alone. */
export function issueErrorText(t: T, te: Te, e: ApiError): string {
  const data = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  if (e.code === 'issue_failed' && typeof data.reason === 'string' && te(`issues.errors.${data.reason}`)) return t(`issues.errors.${data.reason}`)
  if (e.code === 'issue_secret_refused') {
    const field = `issues.field.${String(data.field)}`
    return t('issues.errors.issue_secret_refused', { field: te(field) ? t(field) : String(data.field ?? ''), rule: String(data.rule ?? '') })
  }
  const key = `issues.errors.${e.code}`
  return te(key) ? t(key) : errorText(t, te, e)
}
