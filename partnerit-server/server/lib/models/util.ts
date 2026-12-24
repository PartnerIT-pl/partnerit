// Helpers of the folding code. A payload comes from a client, so every read is defensive: a field of the wrong type is
// treated as absent, and a string is cut to a bounded length so that it fits an index.
import type { syncItem } from '../../db/schema'

/** A row of `sync_item` as the models see it. */
export type ModelItem = typeof syncItem.$inferSelect

export const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

/** The rule of one system group (partnerit-systems `validate_area`). */
export const AREA = /^[a-z0-9][a-z0-9_-]{0,62}$/
/** The most system groups a system may be in (partnerit-systems `MAX_AREAS`). */
export const MAX_AREAS = 16

/**
 * The system groups of a registry item: `areas` (a list, from v0.2.11 on) or the single `area` (a string or null) that older
 * applications sent and that stored items keep. Items that fail the rule are left out, repeats too, the order is kept, at most
 * MAX_AREAS. Null when the item names neither field.
 */
export function areasOf(p: Record<string, unknown>): string[] | null {
  const raw = Array.isArray(p.areas) ? p.areas : 'areas' in p ? [] : 'area' in p ? [p.area] : null
  if (raw === null) return null
  const kept: string[] = []
  for (const a of raw) if (typeof a === 'string' && AREA.test(a) && !kept.includes(a)) kept.push(a)
  return kept.slice(0, MAX_AREAS)
}

/**
 * The value of a fact as the application writes it (`Value` of crates/kb): text, a number, yes or no, a list of texts, or
 * nothing (null). Anything else (an object, a list of other things) is no value a collector or an agent states, so the fold
 * does not store it and the pages never meet one; `undefined` says the value is not one of these.
 */
export function factValue(value: unknown): string | number | boolean | string[] | null | undefined {
  if (value === null || value === undefined) return null
  if (typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined
  if (Array.isArray(value) && value.length <= 1000 && value.every((v) => typeof v === 'string')) return value as string[]
  return undefined
}

/** A non-empty string cut to `max` UTF-16 units (`Infinity`: not cut), never inside a surrogate pair, or null. Numbers are written as text. */
export function clip(value: unknown, max = 200): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  if (typeof value !== 'string' || value.length === 0) return null
  let text = value
  if (text.length > max) {
    text = text.slice(0, max)
    // A cut between the two halves of a pair drops the whole character: a lone half is no text a `jsonb` column takes.
    const last = text.charCodeAt(text.length - 1)
    if (last >= 0xd800 && last <= 0xdbff) text = text.slice(0, -1)
  }
  // A half that came in alone is replaced by U+FFFD, as the database does for a text column; `jsonb` refuses it.
  const whole = text.isWellFormed() ? text : text.toWellFormed()
  return whole.length > 0 ? whole : null
}

/**
 * The times the models store: from 1970-01-01 to the end of the year 9999. A time outside it is no time of any application
 * (and its text form is not one PostgreSQL's `timestamp` reads), so it counts as absent.
 */
export const TIME_MIN = Date.UTC(1970, 0, 1)
export const TIME_MAX = Date.UTC(9999, 11, 31, 23, 59, 59, 999)

/** A date from an RFC 3339 string within TIME_MIN and TIME_MAX, or null. */
export function when(value: unknown): Date | null {
  if (typeof value !== 'string') return null
  const date = new Date(value)
  const ms = date.getTime()
  return Number.isNaN(ms) || ms < TIME_MIN || ms > TIME_MAX ? null : date
}

/**
 * How far ahead of the moment the server received an item a time in its payload may lie. The shared rows of the models are
 * ordered by client-chosen times ("the latest wins"), so a time far in the future would win every later comparison for
 * good. A bound on receipt is the smallest rule that holds: a time in the past is never touched (an offline client sends
 * its older changes later and they must still order by when they happened), a clock a few minutes fast is within the
 * bound, and the bound uses the stored `received_at`, so replaying the stored items (the rebuild) gives the same rows
 * and also repairs rows that an earlier version stored with such a time. Any other rule (clamping at the database, a
 * server-assigned time) either changes the order that the offline case needs or needs a second pass over stored rows.
 */
export const FUTURE_SKEW_MS = 15 * 60 * 1000

/** Like `when`, but a time more than FUTURE_SKEW_MS after the item was received is replaced by the time it was received. */
export function whenBy(value: unknown, item: Pick<ModelItem, 'receivedAt'>): Date | null {
  const date = when(value)
  return date && date.getTime() > item.receivedAt.getTime() + FUTURE_SKEW_MS ? item.receivedAt : date
}

/** A whole number that JavaScript holds exactly (the columns it is written to are `bigint`), or null. */
export function int(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) ? value : null
}

export const INT4_MIN = -2147483648
export const INT4_MAX = 2147483647

/** Like `int`, for a column of type `integer`: a number beyond the column's range is held at its end (an honest client never sends one). */
export function int4(value: unknown): number | null {
  const n = int(value)
  return n === null ? null : Math.min(INT4_MAX, Math.max(INT4_MIN, n))
}

const UUID_IN_UPPER_CASE = /^(?:system:|host:)?(?=[^]*[A-F])[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$/
const ID_FIELDS = ['system_id', 'from_system_id', 'host_id', 'document_id', 'database_id', 'workspace_id', 'parent_id', 'moved_to'] as const

/** An identifier in the one form the application writes: a UUID (bare, or after `system:` or `host:`) in lower case. Any other value as it is. */
export const canonicalId = <T>(value: T): T => (typeof value === 'string' && UUID_IN_UPPER_CASE.test(value) ? (value.toLowerCase() as T) : value)

/**
 * The payload with the identifiers of its systems, hosts, documents and workspaces in their one form, so that two spellings of an
 * identifier are one record: whoever reports it under another spelling is not its first reporter.
 */
export function canonicalIds(p: Record<string, unknown>): Record<string, unknown> {
  let out = p
  const set = (key: string, value: unknown) => {
    if (value !== out[key]) out = { ...out, [key]: value }
  }
  for (const key of ID_FIELDS) if (typeof p[key] === 'string') set(key, canonicalId(p[key]))
  for (const key of ['fact', 'note']) {
    const inner = p[key]
    if (isRecord(inner)) set(key, canonicalIds(inner))
  }
  return out
}

/** The payload of an item as an object with canonical identifiers (a refused item has none). */
export const payloadOf = (item: ModelItem): Record<string, unknown> => (isRecord(item.payload) ? canonicalIds(item.payload) : {})

/** Orders (time, item id) pairs; a missing time comes first. */
export function later(a: { at: Date | null; id: number }, b: { at: Date | null; id: number }): boolean {
  const x = a.at?.getTime() ?? -Infinity
  const y = b.at?.getTime() ?? -Infinity
  return x > y || (x === y && a.id > b.id)
}
