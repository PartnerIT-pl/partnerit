// Translated texts of the registry of systems and of the knowledge base for things the application sends as codes,
// identifiers or times. The error texts of these two areas live in their own groups of the catalogues
// (`registry.errors`, `kb.errors`); every other code falls back to the shared `errors` group.
import type { ApiError } from './api'
import type { CollectorInfo } from './kb-api'
import { dateTime } from './datetime'
import { errorText } from './text'
import { agentName } from './who-text'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** A prefix is unique within its workspace. `held_by`: the system that has it where a system was to go. */
export function prefixTakenText(t: T, e: ApiError): string {
  const prefix = String(e.data?.prefix ?? '')
  const holder = (e.data?.held_by as { name?: string } | undefined)?.name
  return holder ? t('registry.errors.prefixHeld', { prefix, system: holder }) : t('registry.errors.registry_prefix_taken', { prefix })
}

/** The sentence for an error of the registry or of the knowledge base. `detail` (English) is never shown: the
 *  catalogue says the same in the user's language. */
export function kbErrorText(t: T, te: Te, e: ApiError): string {
  if (e.code === 'registry_prefix_taken') return prefixTakenText(t, e)
  if (e.code === 'registry_system_deleted_on_server' && e.data?.deleted_at) return t('registry.errors.deletedOnServerAt', { date: when(String(e.data.deleted_at)) })
  const data = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>
  for (const group of ['registry.errors', 'kb.errors']) {
    const key = `${group}.${e.code}`
    if (te(key)) return t(key, { prefix: '', system: '', ...data, detail: '' })
  }
  return errorText(t, te, e)
}

/** A time of a record (`YYYY-MM-DDTHH:MM:SS.mmmZ`) in the interface language; what is not a time stays as it is. */
export function when(ts: string | null | undefined): string {
  return ts ? dateTime(ts) : ''
}

/** Whether the person emptied this field of a way in: the fact is an empty text (`is_cleared` in crates/kb/src/access.rs). */
export const isClearedAccess = (key: string, value: unknown): boolean => value === '' && key.startsWith('access.')

/** The start of a UUID, as the application's own short identifiers. */
export const shortId = (id: string) => id.slice(0, 8)

/** A catalogue key cannot hold the dot or the hyphen of a collector's identifier. */
export const keyOf = (id: string) => id.replace(/[^a-z0-9]+/gi, '_')

/** What a collector reads, in the user's language where the page knows the collector; else the application's English.
 *  The catalogues hold `kb.purpose.<id>` and `kb.topic.<topic>` for every collector of the application: the test
 *  `crates/kb/tests/collector_catalogue.rs` fails when a collector has no English or Polish entry (job-xo7), so the
 *  English fallback is only for a page older than the application. */
export function collectorPurpose(t: T, te: Te, c: CollectorInfo): string {
  const key = `kb.purpose.${keyOf(c.id)}`
  return te(key) ? t(key) : c.purpose
}

/** The short name of a collector: its topic (`linux.listening` is "Listening ports"); an unknown topic shows the id. */
export function collectorName(t: T, te: Te, c: CollectorInfo): string {
  const topic = c.id.includes('.') ? c.id.slice(c.id.indexOf('.') + 1) : c.id
  const key = `kb.topic.${keyOf(topic)}`
  return te(key) ? t(key) : c.id
}

export function platformName(t: T, te: Te, platform: string): string {
  const key = `kb.platform.${keyOf(platform)}`
  return te(key) ? t(key) : platform
}

/** The author of what a person wrote (`PERSON_AUTHOR_PREFIX` in crates/kb/src/model.rs). */
export const PERSON = /^user:/

/** Who wrote a note or a fact: a person by the name alone, or an agent as `<cli>:<conversation>`. */
export function authorText(t: T, te: Te, author: string): string {
  if (PERSON.test(author)) return author.replace(PERSON, '')
  const m = /^([a-z][a-z0-9_-]*):(.+)$/i.exec(author)
  if (!m || !te(`agent.cli.${m[1]}`)) return author
  return agentName(t, te, m[1], m[2])
}

/** How a person's fact came to be: the application's own three texts (`crates/services/src/access.rs`) in the person's language, any other as it is stored. */
const PERSON_BASIS: Record<string, string> = {
  'entered in the Systems view': 'entered',
  'confirmed in the Systems view': 'confirmed',
  'retired in the Systems view': 'retired',
}
export function basisText(t: T, fact: { author: string; basis: string }): string {
  const known = PERSON.test(fact.author) && Object.hasOwn(PERSON_BASIS, fact.basis) ? PERSON_BASIS[fact.basis] : undefined
  return known ? t(`kb.facts.personBasis.${known}`) : fact.basis
}
