// What the person confirms before the first connection through an entry (job-49zc): which facts are sent to
// `kb_access_confirm`, and where each of them comes from, in words. Only types are imported, so a script can run this file
// (scripts/check-access-confirm.mjs).
import type { AccessEntry, AccessSource } from './access'

type T = (key: string, named?: Record<string, unknown>) => string

/** The facts a confirmation is about: of each field the one the entry shows (the core puts it first), unless the person
 *  wrote it or this core read it. A value that lost to another is only listed under "values differ": confirmed, it would
 *  become the person's own and take the place of the one they saw. */
export function unconfirmed(e: AccessEntry): AccessSource[] {
  if (!e.needs_confirmation) return []
  const seen = new Set<string>()
  return e.sources.filter((s) => {
    if (seen.has(s.field)) return false
    seen.add(s.field)
    return s.kind === 'agent' || s.confidence === 'to_confirm'
  })
}

/** The ids `kb_access_confirm` takes. */
export const toConfirm = (e: AccessEntry): string[] => unconfirmed(e).map((s) => s.fact_id)

/** Where an unconfirmed value comes from, in a sentence. "Read from the configuration" is said only of what this core read
 *  there. `day` and `author` are access-text.ts's and kb-text.ts's words for a date and an author. */
export function originText(t: T, s: AccessSource, day: (ts: string) => string, author: (a: string) => string): string {
  const date = day(s.date)
  // A person of another core is named without the prefix of their facts' author.
  const by = s.author ? author(s.author).replace(/^user:/, '') : null
  if (s.elsewhere) return by ? t('connect.dialog.confirmElsewhereBy', { author: by, date }) : t('connect.dialog.confirmElsewhere', { date })
  if (s.by_agent) return t('connect.dialog.confirmAgentConnection', { date })
  if (s.kind === 'agent') return t('connect.dialog.confirmAgent', { agent: by ?? t('connect.kind.agent'), date, basis: s.basis })
  return t('connect.dialog.confirmConfiguration', { date })
}
