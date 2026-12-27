// The rules of the window's questions that need no page: which question is shown, when a person counts as typing somewhere
// else, how long an approving button waits. The page's part is in question-turn.ts, typing.ts and settle.ts; the checks of
// `scripts/check-question-rules.mjs` run this file as it is.

/** Which kind of question it is; the order is the order in which waiting questions are taken. */
export const QUEUES = ['link', 'core', 'ssh', 'rdp', 'vnc', 'console', 'web'] as const
export type Queue = (typeof QUEUES)[number]

/** `modal`: a dialog over the window; a number: on that tab, which the person is looking at; `away`: on a tab the person is
 *  not looking at, where it waits marked and announced. */
export type Place = 'modal' | 'away' | number

export interface Asked {
  key: string
  queue: Queue
  place: Place
  /** The person's own action made it: they connect and wait for it. */
  own: boolean
  /** It belongs to the attempt that runs in the Connect dialog, which covers the tabs. */
  first: boolean
  /** The order of arrival, across the cores. */
  seq: number
}

/**
 * The question to show next, when none is shown: the Connect dialog's own, then by kind, on the tab being looked at before
 * a dialog, then the one that has waited longest. This order never replaces a question that is shown: that one keeps its
 * place until it is answered, is gone, or the person leaves its tab.
 * `busy`: the person types or connects, so a question they did not cause would only wait: theirs go first, then one on the
 * shown tab, which is seen there without the keyboard.
 */
export function nextQuestion(asked: readonly Asked[], busy = false): Asked | null {
  const waits = (a: Asked) => (!busy || a.own ? 0 : a.place === 'modal' ? 200 : 100)
  const rank = (a: Asked) => (a.first ? -1 : waits(a) + QUEUES.indexOf(a.queue) * 2 + (a.place === 'modal' ? 1 : 0))
  return [...asked].filter((a) => a.place !== 'away').sort((a, b) => rank(a) - rank(b) || a.seq - b.seq)[0] ?? null
}

/** Whether `next` takes the turn from `waiting`, which waits for the person to stop typing: a question of the person's own, and
 *  one on the shown tab when `waiting` is a dialog that nobody sees yet. */
export const takesTurn = (waiting: Asked, next: Asked): boolean => next.key !== waiting.key && (next.own || (typeof next.place === 'number' && waiting.place === 'modal'))

/** While the person's own connection is being made, and this long at most, a dialog they did not cause waits: a password asked
 *  for then would be taken for the one of their connection. */
export const CONNECTING_MS = 30_000

/** A person who pressed a key, or clicked, this recently in a terminal, a desktop or a field is typing there. */
export const TYPING_MS = 10_000
/** After Enter in an agent's tab the person waits for the agent, and after a button in a form they may be done with it: a question
 *  may take the keyboard after this pause. */
export const AFTER_ENTER_MS = 1500

export interface LastKey {
  /** Milliseconds since the last key or click. */
  idle: number
  enter: boolean
  /** `button`: a button in the form they were typing in. */
  where: 'agent' | 'terminal' | 'field' | 'button'
}

/** Whether the person is typing: a question they did not cause does not take the keyboard meanwhile. Enter in a field may begin a
 *  new line, so it says nothing; a form that is sent does (typing.ts). */
export function stillTyping(k: LastKey | null): boolean {
  if (!k) return false
  return k.idle < (k.where === 'button' || (k.enter && k.where === 'agent') ? AFTER_ENTER_MS : TYPING_MS)
}

/** How long the keyboard rests after a question that is gone when nothing had been typed: the pause without keys. */
export const HOLD_PAUSE_MS = 1500

/** How long a button that approves something waits after it appears, or after it comes under a pointer at rest. */
export const SETTLE_MS = 700
