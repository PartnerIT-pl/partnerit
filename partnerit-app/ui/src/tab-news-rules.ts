// The rules of the marks that say what goes on in a tab (tab-news.ts): when what a terminal wrote is new output, when an
// agent has finished an answer nobody has seen, and how long it has been working. Without the page, so that scripts/check-tab-news.mjs runs them.

/** What the rule needs of a terminal's normal screen (xterm's `IBuffer`). */
export interface Rows {
  readonly baseY: number
  readonly length: number
  getLine(y: number): { translateToString(trimRight?: boolean): string } | undefined
}

/** The last row of the screen with text in it, from 0 at its top; -1 for an empty screen. */
export function lastRow(rows: Rows): number {
  for (let y = rows.length - 1; y >= rows.baseY; y--) if (rows.getLine(y)?.translateToString(true).trim()) return y - rows.baseY
  return -1
}

/** For this long after a change of size, a repaint or the start, what a terminal writes is the same text drawn again. */
export const REDRAW_MS = 1000

/**
 * New output is text below the last text there was when the tab was last looked at. That text goes up as the screen scrolls,
 * and what a progress bar, a spinner or `top` writes again stays above its end, however often.
 */
export const isNew = (at: { last: number; from: number; scrolled: number }): boolean => at.last > at.from - at.scrolled

/** How far the screen has scrolled since `then`. `line` is where the row above the screen is now: null when it is gone,
 *  from a full history or because the history was cleared, which `null` as the answer says. */
export function scrolledBy(then: { baseY: number }, now: { baseY: number; line: number | null }): number | null {
  if (now.line !== null) return now.baseY - 1 - now.line
  return now.baseY < then.baseY ? null : then.baseY ? Infinity : now.baseY
}

/** For this long the first output of a tab nobody has looked at yet is its start: a shell opened again draws its prompt then. */
export const START_MS = 10_000

/** What the core says of an agent (api.ts `AgentActivity`). */
interface Activity {
  state: string
  since: number | string | null
}

/**
 * Whether an agent has finished an answer the person has not seen. `before` is the last the page knew of the agent; with nothing
 * known before (a tab opened again, a window loaded again) an answer that is there already is an old one. An answer that was
 * finished between two reports has another time.
 */
export const isFinished = (before: Activity | null, now: Activity): boolean => now.state === 'done' && before !== null && (before.state !== 'done' || before.since !== now.since)

/** The whole minutes an agent has been at it; null when the core gave no time. The core's clock may be another machine's. */
export function minutesSince(since: number | string | null | undefined, now: number): number | null {
  const from = typeof since === 'string' ? Date.parse(since) : (since ?? NaN)
  return Number.isFinite(from) ? Math.max(0, Math.floor((now - from) / 60_000)) : null
}
