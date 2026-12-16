// The whole days of the audit's Time filter, as the person's clock has them. A day is not always 24 hours long, so its
// start is asked of the calendar and never counted back in hours. This file imports nothing, so a script can run it.

/** The first moment of the day `back` days before the day of `now`, in local time. */
const dayStart = (now: Date, back: number) => new Date(now.getFullYear(), now.getMonth(), now.getDate() - back)

/** Today so far, or the whole of yesterday; both ends belong to it (a record's time has milliseconds). */
export function dayBounds(period: 'today' | 'yesterday', now: Date = new Date()): { from: string; to: string | null } {
  if (period === 'today') return { from: dayStart(now, 0).toISOString(), to: null }
  return { from: dayStart(now, 1).toISOString(), to: new Date(dayStart(now, 0).getTime() - 1).toISOString() }
}
