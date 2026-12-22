// The time left to answer a question that waits for the person (owner's request, 2026-12-22). A core sends each timed
// question with `answerWithinMs`: the milliseconds left when it sent it, never a moment of its clock (a remote core's
// clock can differ from this computer's). The page turns that into a deadline on its own clock when the question
// arrives, and shows the seconds left from it. `null` or a missing field: the question has no limit, or the limit can
// be extended, so no timer is shown.

/** A moment of this page's own clock (`performance.now()`), or null when the question has no time limit. */
export type AnswerDeadline = number | null

/** The deadline of a question that arrived now with `answerWithinMs` left (call it when the question is received). */
export function deadlineFrom(answerWithinMs: number | null | undefined, now: number = performance.now()): AnswerDeadline {
  return typeof answerWithinMs === 'number' && Number.isFinite(answerWithinMs) ? now + Math.max(0, answerWithinMs) : null
}

/** Whole seconds left until `deadline` (rounded up, never below zero); null without a deadline. */
export function secondsLeft(deadline: AnswerDeadline, now: number = performance.now()): number | null {
  return deadline === null ? null : Math.max(0, Math.ceil((deadline - now) / 1000))
}
