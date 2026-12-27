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

/** The entry as the dialog shows it (`shown` of the person's openings): the core opens the entry only while it is this one
 *  and nothing in it waits for a confirmation. `binding`: the record's link that the dialog shows for a web panel's forward. */
export interface ShownEntry {
  address: string | null
  port: number | null
  display: number | null
  url: string | null
  account: string | null
  domain: string | null
  via: string | null
  kubernetes: string | null
  awsSsm: string | null
  gcpIap: string | null
  azureBastion: string | null
  core: string | null
  serialPort: string | null
  line: string | null
  readyLines: boolean | null
  binding: string | null
}
export const shownEntry = (e: AccessEntry, binding?: string | null): ShownEntry => ({
  address: e.address,
  port: e.port,
  display: e.display,
  url: e.url,
  account: e.account,
  domain: e.domain,
  via: e.via,
  kubernetes: e.kubernetes ?? null,
  awsSsm: e.aws_ssm ?? null,
  gcpIap: e.gcp_iap ?? null,
  azureBastion: e.azure_bastion ?? null,
  core: e.core ?? null,
  serialPort: e.serial_port ?? null,
  line: e.line ?? null,
  readyLines: e.ready_lines ?? null,
  binding: binding || null,
})

/** The kinds of a refused opening after which the dialog reads the ways in again: the entry is not what it showed. */
export const isStaleEntry = (kind: unknown): boolean => kind === 'entry_changed' || kind === 'needs_confirmation' || kind === 'no_entry'

/** The ids `kb_access_confirm` takes. */
export const toConfirm = (e: AccessEntry): string[] => unconfirmed(e).map((s) => s.fact_id)

/** What a confirmation stands for: another text when a value, or where it comes from, has changed. */
export const confirmKey = (e: AccessEntry | null | undefined): string => (e ? JSON.stringify([e.protocol, e.id, unconfirmed(e).map((s) => [s.fact_id, s.field, s.value])]) : '')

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
