// Helpers of the folding code. A payload comes from a client, so every read is defensive: a field of the wrong type is
// treated as absent, and a string is cut to a bounded length so that it fits an index.
import type { syncItem } from '../../db/schema'

/** A row of `sync_item` as the models see it. */
export type ModelItem = typeof syncItem.$inferSelect

export const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

/** A non-empty string cut to `max` characters (`Infinity`: not cut), or null. Numbers are written as text. */
export function clip(value: unknown, max = 200): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  return typeof value === 'string' && value.length > 0 ? value.slice(0, max) : null
}

/** A date from an RFC 3339 string, or null. */
export function when(value: unknown): Date | null {
  if (typeof value !== 'string') return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

export function int(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) ? value : null
}

/** The payload of an item as an object (a refused item has none). */
export const payloadOf = (item: ModelItem): Record<string, unknown> => (isRecord(item.payload) ? item.payload : {})

/** Orders (time, item id) pairs; a missing time comes first. */
export function later(a: { at: Date | null; id: number }, b: { at: Date | null; id: number }): boolean {
  const x = a.at?.getTime() ?? -Infinity
  const y = b.at?.getTime() ?? -Infinity
  return x > y || (x === y && a.id > b.id)
}
