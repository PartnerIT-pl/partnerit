// The rules of the window's questions that need no page: which question is shown, when a person counts as typing somewhere
// else, how long an approving button waits. The page's part is in question-turn.ts, typing.ts and settle.ts; the checks of
// `scripts/check-question-rules.mjs` run this file as it is.

/** Which kind of question it is; the order is the order in which waiting questions are taken. */
export const QUEUES = ['link', 'core', 'ssh', 'rdp', 'vnc', 'web'] as const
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
 */
export function nextQuestion(asked: readonly Asked[]): Asked | null {
  const rank = (a: Asked) => (a.first ? -1 : QUEUES.indexOf(a.queue) * 2 + (a.place === 'modal' ? 1 : 0))
  return [...asked].filter((a) => a.place !== 'away').sort((a, b) => rank(a) - rank(b) || a.seq - b.seq)[0] ?? null
}

/** A person who pressed a key this recently in a terminal, a desktop or a field is typing there. */
export const TYPING_MS = 10_000
/** After Enter in an agent's tab the person waits for the agent: its question may take the keyboard after this pause. */
export const AFTER_ENTER_MS = 1500

export interface LastKey {
  /** Milliseconds since the last key. */
  idle: number
  enter: boolean
  where: 'agent' | 'terminal' | 'field'
}

/** Whether the person is typing: a question they did not cause does not take the keyboard meanwhile. */
export function stillTyping(k: LastKey | null): boolean {
  if (!k) return false
  // Enter sends a form: what comes next is the answer to it.
  if (k.enter && k.where === 'field') return false
  return k.idle < (k.enter && k.where === 'agent' ? AFTER_ENTER_MS : TYPING_MS)
}

/** How long the keyboard rests after a question that is gone when nothing had been typed: the pause without keys. */
export const HOLD_PAUSE_MS = 1500

/** How long a button that approves something waits after it appears, or after it comes under a pointer at rest. */
export const SETTLE_MS = 700
