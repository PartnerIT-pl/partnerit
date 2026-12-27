// The ways into a host in words (access.ts): where an entry comes from, its marks, the result of its last check, and the
// cores, as the person knows them (by their names on this window's list of cores where they are on it).
import { plain } from './excerpt-lines'
import type { AccessEntry, AccessSource, LastCheck } from './access'
import { winnerSource } from './access'
import { coreLabel, cores } from './cores'
import { dateTime } from './datetime'
import { authorText } from './kb-text'
import type { CoreRow } from './api'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** The day of a time (`2026-12-10`) in the interface's format: the date part of the full stamp. */
export function day(ts: string | null | undefined): string {
  if (!ts) return ''
  return /^\d{4}-\d{2}-\d{2}$/.test(ts) ? ts : dateTime(ts)
}

/** The window's core whose instance this is (`<account>@<computer> (<instance>)` or the bare instance). */
export function coreOfInstance(text: string): CoreRow | undefined {
  const instance = /\(([^)]+)\)\s*$/.exec(text)?.[1] ?? text
  return cores.view?.cores.find((c) => c.core?.instance === instance)
}

/** A core named by a record (`<account>@<computer> (<instance>)`): its name on the list, else the account and computer. */
export function coreWords(t: T, text: string): string {
  const row = coreOfInstance(text)
  return row ? coreLabel(t, row) : text.replace(/\s*\([^)]*\)\s*$/, '')
}

/** The protocol's name as people say it. */
export const protocolName = (t: T, p: string) => t(`connect.protocol.${['ssh', 'rdp', 'vnc', 'web', 'telnet', 'serial'].includes(p) ? p : 'other'}`, { protocol: p })

/** Where a value comes from, with its date: "yours, 2026-12-10", "suggested by Claude Code (ab12cd34), 2026-11-02". */
export function sourceText(t: T, te: Te, s: AccessSource | undefined, e?: AccessEntry): string {
  if (!s) return ''
  const date = day(s.date)
  switch (s.kind) {
    case 'person':
      return t('connect.source.person', { date })
    case 'configuration':
      return s.confidence === 'to_confirm' ? t('connect.source.configurationToConfirm', { date }) : t('connect.source.configuration', { date })
    case 'connection': {
      const from = e?.reached_from[0]
      const used = day(e?.last_used ?? s.date)
      return from ? t('connect.source.connectionFrom', { date: used, core: coreWords(t, from) }) : t('connect.source.connection', { date: used })
    }
    case 'agent':
      return s.author ? t('connect.source.agentBy', { agent: authorText(t, te, s.author), date }) : t('connect.source.agent', { date })
  }
}

/** The entry's own source (that of its identifying field). */
export const entrySource = (t: T, te: Te, e: AccessEntry) => sourceText(t, te, winnerSource(e), e)

/** The source kind in a word, for a value that lost to another ("differs: 2200 (an agent's, 2026-11-02)"). */
export const kindWord = (t: T, kind: string) => t(`connect.kind.${kind}`)

/** The result of a check in words. */
export function checkText(t: T, c: LastCheck): string {
  const named = { detail: c.detail, core: coreWords(t, c.core), date: dateTime(c.date) }
  return t(`connect.check.${c.status === 'answers' ? 'answers' : c.status === 'other' ? 'other' : 'noAnswer'}`, named)
}

/** A value of a fact as shown in a sentence. */
export const valueText = (v: unknown) => plain(Array.isArray(v) ? v.join(', ') : String(v))
