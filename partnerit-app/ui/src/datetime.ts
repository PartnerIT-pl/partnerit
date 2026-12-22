// Dates, times and numbers in the interface language. `toLocaleString()` without a locale follows the browser's
// language, which in the system WebView (and in the preview's Chromium) need not be the language the interface speaks:
// an English window on a Polish system showed "1 lis 2026" (job-l81). Every date or time the window shows goes through
// here, and so does every number with a fraction ("2.1 KB" / "2,1 KB", job-0t3).

let locale = 'en'

/**
 * Sets the locale of every date, time and number: the interface language (`en`, `pl`), refined by the first of the system's
 * preferred languages in that same language, so an English interface on a British system keeps the day-month order
 * and the 24-hour clock of `en-GB`. Called once by `setupI18n`.
 */
export function setDateLocale(language: string, preferred: readonly string[] = navigator.languages ?? []): void {
  const regional = preferred.find((tag) => tag.toLowerCase().split(/[-_]/)[0] === language)
  try {
    locale = Intl.DateTimeFormat.supportedLocalesOf(regional ? [regional] : [])[0] ?? language
  } catch {
    locale = language
  }
}

const formats = new Map<string, Intl.DateTimeFormat>()
function format(options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const key = `${locale}|${JSON.stringify(options)}`
  let f = formats.get(key)
  if (!f) formats.set(key, (f = new Intl.DateTimeFormat(locale, options)))
  return f
}

const asDate = (value: string | number | Date): Date | null => {
  const d = value instanceof Date ? value : new Date(value)
  return Number.isNaN(d.getTime()) ? null : d
}

/** A date with its time ("Nov 1, 2026, 2:32 PM" / "1 lis 2026, 14:32"); a string that is not a time stays as it is. */
export function dateTime(value: string | number | Date): string {
  const d = asDate(value)
  return d ? format({ dateStyle: 'medium', timeStyle: 'short' }).format(d) : String(value)
}

/** A date without its time ("Dec 22, 2026" / "22 gru 2026"); a string that is not a time stays as it is. */
export function dateOnly(value: string | number | Date): string {
  const d = asDate(value)
  return d ? format({ dateStyle: 'medium' }).format(d) : String(value)
}

/** The time of day ("2:32 PM" / "14:32"); with its date when it was more than 20 hours ago. */
export function recentTime(value: string | number | Date): string {
  const d = asDate(value)
  if (!d) return String(value)
  return Date.now() - d.getTime() > 20 * 3600_000 ? dateTime(d) : format({ timeStyle: 'short' }).format(d)
}

/** The time of day with seconds, for events of the running session. */
export function timeOfDay(value: string | number | Date): string {
  const d = asDate(value)
  return d ? format({ timeStyle: 'medium' }).format(d) : String(value)
}

/** The date and the time with seconds ("Nov 1, 2026, 2:32:05 PM" / "1 lis 2026, 14:32:05"): a record's moment. */
export function stamp(value: string | number | Date): string {
  const d = asDate(value)
  return d ? format({ dateStyle: 'medium', timeStyle: 'medium' }).format(d) : String(value)
}

/** The time of day for an event of today, else the date and the time: the rows of a log. */
export function logTime(value: string | number | Date): string {
  const d = asDate(value)
  if (!d) return String(value)
  return d.toDateString() === new Date().toDateString() ? timeOfDay(d) : stamp(d)
}

const numbers = new Map<string, Intl.NumberFormat>()
/** A number with exactly `digits` fraction digits, in the interface language: "2.1" in English, "2,1" in Polish. */
export function decimal(value: number, digits: number): string {
  const key = `${locale}|${digits}`
  let f = numbers.get(key)
  if (!f) numbers.set(key, (f = new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits })))
  return f.format(value)
}
