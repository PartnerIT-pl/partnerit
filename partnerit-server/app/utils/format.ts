// One way to write a time on every page: UTC, `2026-12-01 09:00:00`. The records come from many devices and are
// compared with logs, so the pages do not convert to the reader's time zone; every label of a time says "UTC".

/** `2026-12-01 09:00:00` (UTC) from an ISO 8601 time; an empty string when there is none. */
export function utcTime(iso: string | null | undefined, seconds = true): string {
  if (!iso) return ''
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  const text = date.toISOString()
  return `${text.slice(0, 10)} ${text.slice(11, seconds ? 19 : 16)}`
}

/** A date-only value of a "to" filter means the whole day: the API reads a bare date as its first instant. */
export function endOfDay(value: string): string {
  return /^\d{4}-\d{2}-\d{2}$/.test(value) ? `${value}T23:59:59.999Z` : value
}

/** A value of one path segment of an API address or of a page address. */
export const segment = (value: string | number): string => encodeURIComponent(String(value))

/** A route parameter as one string (a repeated parameter counts as absent). */
export function param(value: unknown): string {
  return typeof value === 'string' ? value : ''
}
