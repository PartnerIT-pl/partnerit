// Query-string parsing of the manager API. Plain TypeScript (no Nuxt auto-imports), so it can be unit-tested.
// Every failure is a ParamError; the handler wrapper (server/utils/manager.ts) answers it with 400 and the message.
import { sql, type SQL } from 'drizzle-orm'

/**
 * A parameter the endpoint did not accept. `code` says what is wrong with it (the page has a sentence for each),
 * `param` is its name and `details` the numbers or the list the sentence needs.
 */
export class ParamError extends Error {
  constructor(
    message: string,
    public readonly code: string = 'invalid_request',
    public readonly param?: string,
    public readonly details?: Record<string, string | number>,
  ) {
    super(message)
  }
}

export const DEFAULT_PAGE_SIZE = 50
export const MAX_PAGE_SIZE = 200
export const MAX_TEXT = 200

export type Query = Record<string, unknown>

/** Refuses a parameter that the endpoint does not know (a typo would otherwise silently widen a filter). */
export function known(query: Query, names: readonly string[]): void {
  for (const name of Object.keys(query)) {
    if (!names.includes(name) && !LIST_PARAMS.includes(name)) throw new ParamError(`unknown parameter "${name.slice(0, 40)}"`, 'unknown_parameter', name.slice(0, 40))
  }
}

const LIST_PARAMS = ['page', 'limit', 'sort', 'order']

function single(query: Query, name: string): string | undefined {
  const value = query[name]
  if (value === undefined) return undefined
  if (Array.isArray(value)) throw new ParamError(`${name} must be given once`, 'given_once', name)
  if (typeof value !== 'string') throw new ParamError(`${name} must be a string`, 'not_text', name)
  return value === '' ? undefined : value
}

export function text(query: Query, name: string, max = MAX_TEXT): string | undefined {
  const value = single(query, name)
  if (value !== undefined && value.length > max) throw new ParamError(`${name} is at most ${max} characters`, 'too_long', name, { max })
  return value
}

export function oneOf<T extends string>(query: Query, name: string, allowed: readonly T[]): T | undefined {
  const value = single(query, name)
  if (value === undefined) return undefined
  if (!(allowed as readonly string[]).includes(value)) throw new ParamError(`${name} must be one of: ${allowed.join(', ')}`, 'invalid_choice', name, { values: allowed.join(', ') })
  return value as T
}

/** A time: an ISO 8601 date or date-time. */
export function time(query: Query, name: string): Date | undefined {
  const value = single(query, name)
  if (value === undefined) return undefined
  const date = /^\d{4}-\d{2}-\d{2}([T ][0-9:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(value) ? new Date(value) : new Date(Number.NaN)
  if (Number.isNaN(date.getTime())) throw new ParamError(`${name} must be an ISO 8601 date or date-time`, 'invalid_date', name)
  return date
}

/**
 * The end of a period (`to` filters, compared with "at or before"): like `time`, but a bare date ("2026-12-01") means the
 * whole day, so it becomes the last millisecond of that day (UTC). A date-time is taken as it is.
 */
export function timeEnd(query: Query, name: string): Date | undefined {
  const date = time(query, name)
  if (date === undefined) return undefined
  const value = query[name]
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) ? new Date(date.getTime() + 24 * 3600 * 1000 - 1) : date
}

export function integer(query: Query, name: string, min: number, max: number): number | undefined {
  const value = single(query, name)
  if (value === undefined) return undefined
  const number = Number(value)
  if (!/^-?\d+$/.test(value) || !Number.isSafeInteger(number) || number < min || number > max) throw new ParamError(`${name} must be an integer from ${min} to ${max}`, 'out_of_range', name, { min, max })
  return number
}

/** `1`, `true` or `yes` is on; absent or `0`, `false`, `no` is off. */
export function flag(query: Query, name: string): boolean {
  const value = single(query, name)
  if (value === undefined || ['0', 'false', 'no'].includes(value)) return false
  if (['1', 'true', 'yes'].includes(value)) return true
  throw new ParamError(`${name} must be 1 or 0`, 'not_flag', name)
}

export interface ListParams<S extends string> {
  page: number
  limit: number
  offset: number
  sort: S
  order: 'asc' | 'desc'
}

/** `page` (from 1), `limit` (1 to MAX_PAGE_SIZE), `sort` (one of `sorts`) and `order`. */
export function listParams<S extends string>(query: Query, sorts: readonly S[], defaultSort: S, defaultOrder: 'asc' | 'desc' = 'desc', sizes: { max?: number; default?: number } = {}): ListParams<S> {
  const page = integer(query, 'page', 1, 1_000_000) ?? 1
  const limit = integer(query, 'limit', 1, sizes.max ?? MAX_PAGE_SIZE) ?? sizes.default ?? DEFAULT_PAGE_SIZE
  return { page, limit, offset: (page - 1) * limit, sort: oneOf(query, 'sort', sorts) ?? defaultSort, order: oneOf(query, 'order', ['asc', 'desc'] as const) ?? defaultOrder }
}

/** The body of every list answer. */
export function pageOf<T, S extends string>(items: T[], total: number, p: ListParams<S>) {
  return { v: 1, items, page: p.page, limit: p.limit, total, sort: p.sort, order: p.order }
}

/** A LIKE pattern that matches `value` anywhere (the wildcards of the value itself are escaped). */
export const contains = (value: string): string => `%${value.replace(/[\\%_]/g, '\\$&')}%`

export const iso = (date: Date | null | undefined): string | null => (date ? date.toISOString() : null)

/** `a AND b AND ...` of the conditions that exist. */
export function allOf(conditions: Array<SQL | undefined>): SQL | undefined {
  const present = conditions.filter((c): c is SQL => c !== undefined)
  return present.length === 0 ? undefined : present.length === 1 ? present[0] : sql.join(present.map((c) => sql`(${c})`), sql` and `)
}
