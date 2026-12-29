// The rules of two tabs shown together (GitHub issue 4). No imports: scripts/check-split.mjs runs them.
//
//   - Two tabs at most, a pair, of any kind: terminals, agents, sessions and the views (Audit, Incidents, Issues, Systems). A
//     view needs more width than a terminal. In a WebView without container queries a view is shown alone, since its
//     layout could not follow its pane.
//   - The pair is shown while one of its two tabs is the selected one. Any other tab that is selected is shown alone and
//     the pair waits: selecting either of its tabs shows both again. Nothing the person opens or looks at breaks a pair.
//   - The selected tab is the pane that is worked in: the keyboard goes there and the shortcuts act on it. The other pane goes on
//     as it is: a terminal runs, a view keeps its list up to date.
//   - The person chooses side by side or one above the other. Where the chosen one does not fit, the other is used; where
//     neither does, the selected tab is shown alone until there is room.
//   - A pair ends when the person ends it or when one of the two is closed; the other one is then shown alone.

export interface Pair {
  /** The keys of the two tabs: the pane at the start (or the top) and the other. */
  first: number
  second: number
}
export type Direction = 'columns' | 'rows'
/** The size of the work area, in pixels, and the root's font size: what fits follows the text size. */
export interface Room {
  width: number
  height: number
  rem: number
}

/** The least width and height of a pane and the thickness of the divider, in rem: about 35 columns, or a bar and 5 lines. */
export const MIN_WIDTH = 19
/** The least width of a pane with a view (Audit, Incidents, Issues, Systems): its filters and one column of its list. */
export const MIN_VIEW_WIDTH = 26
export const MIN_HEIGHT = 9
export const DIVIDER = 0.5

/** The least widths of the two panes, the first and the second, in rem. */
export type Widths = readonly [number, number]
const EQUAL: Widths = [MIN_WIDTH, MIN_WIDTH]

export const inPair = (pair: Pair | null, key: number | null): boolean => pair !== null && key !== null && (pair.first === key || pair.second === key)

/** The other tab of the pair, or null when `key` is not in it. */
export function partnerIn(pair: Pair | null, key: number | null): number | null {
  if (!pair || key === null) return null
  return pair.first === key ? pair.second : pair.second === key ? pair.first : null
}

export const swapped = (pair: Pair): Pair => ({ first: pair.second, second: pair.first })

const along = (direction: Direction, room: Room) => (direction === 'columns' ? room.width : room.height)
const least = (direction: Direction, room: Room, widths: Widths, at: 0 | 1) => (direction === 'columns' ? widths[at] : MIN_HEIGHT) * room.rem

export const fits = (direction: Direction, room: Room, widths: Widths = EQUAL): boolean =>
  along(direction, room) >= least(direction, room, widths, 0) + least(direction, room, widths, 1) + DIVIDER * room.rem

/** How the pair is laid out in the room there is. Before the room is measured it is as the person chose. */
export function arrangement(chosen: Direction, room: Room | null, widths: Widths = EQUAL): Direction | 'one' {
  if (!room || fits(chosen, room, widths)) return chosen
  const other = chosen === 'columns' ? 'rows' : 'columns'
  return fits(other, room, widths) ? other : 'one'
}

/** The tabs on screen, in their order there. */
export function shownOf(pair: Pair | null, active: number | null, layout: Direction | 'one'): number[] {
  if (active === null) return []
  return pair && inPair(pair, active) && layout !== 'one' ? [pair.first, pair.second] : [active]
}

/** The strip's order: as opened (`place` says where the person put a tab), with the pair's two tabs side by side, in the order
 *  of their panes, where the earlier one is. */
export function stripOrder<T extends { key: number }>(tabs: readonly T[], pair: Pair | null, place: (key: number) => number = (key) => key): T[] {
  const inOrder = [...tabs].sort((a, b) => place(a.key) - place(b.key))
  const two = pair ? [pair.first, pair.second].map((k) => inOrder.find((t) => t.key === k)) : []
  if (!two[0] || !two[1]) return inOrder
  const at = Math.min(inOrder.indexOf(two[0]), inOrder.indexOf(two[1]))
  const rest = inOrder.filter((t) => !two.includes(t))
  return [...rest.slice(0, at), two[0], two[1], ...rest.slice(at)]
}

/**
 * The tab that the shortcut puts beside `active`: the one shown before it, since those two are what the person goes back
 * and forth between; else its neighbour in the strip. `recent` is the order they were shown in, the last one first.
 */
export function companionOf(active: number, recent: readonly number[], keys: readonly number[]): number | null {
  const before = recent.find((k) => k !== active && keys.includes(k))
  if (before !== undefined) return before
  const at = keys.indexOf(active)
  return keys[at + 1] ?? keys[at - 1] ?? null
}

/** The least and the most of the first pane's share, so that both keep their least size. */
export function shareLimits(direction: Direction, room: Room, widths: Widths = EQUAL): { min: number; max: number } {
  const both = Math.max(1, along(direction, room) - DIVIDER * room.rem)
  const [first, second] = [least(direction, room, widths, 0), least(direction, room, widths, 1)]
  // Too little room for the two: it is shared as they need it.
  if (first + second >= both) return { min: first / (first + second), max: first / (first + second) }
  return { min: first / both, max: 1 - second / both }
}

export function clampShare(share: number, direction: Direction, room: Room | null, widths: Widths = EQUAL): number {
  if (!room) return share
  const { min, max } = shareLimits(direction, room, widths)
  return Math.min(max, Math.max(min, share))
}

/** The share that puts the divider's middle at `at` pixels from the start of the work area. */
export function shareAt(at: number, direction: Direction, room: Room, widths: Widths = EQUAL): number {
  const divider = DIVIDER * room.rem
  return clampShare((at - divider / 2) / Math.max(1, along(direction, room) - divider), direction, room, widths)
}
