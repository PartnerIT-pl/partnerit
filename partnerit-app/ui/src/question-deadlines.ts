// When each timed question has to be answered, on this page's clock (job-7sat). A question arrives with `answerWithinMs`
// (answer-deadline.ts); its deadline is taken when its list or its event arrives, not when a dialog first shows it, so a
// question that waited behind another one does not claim more time than it has. A list read again (an event, or the
// page reading it after a missed event) comes with its time already aged by the core, so every list replaces the
// deadlines of its kind and core. The components read them by the question's kind, core and id (ui/TimeLeft.vue).
import { reactive } from 'vue'
import { deadlineFrom, type AnswerDeadline } from './answer-deadline'

type Timed = { id: number | string; answerWithinMs?: number | null }

const table = reactive(new Map<string, number>())
const keyOf = (kind: string, core: string, id: number | string) => `${kind}\u0000${core}\u0000${id}`

/** The whole list of questions of `kind` on `core` arrived: it replaces what was known of them. */
export function noteDeadlines(kind: string, core: string, questions: readonly Timed[]): void {
  const prefix = keyOf(kind, core, '')
  for (const k of [...table.keys()]) if (k.startsWith(prefix)) table.delete(k)
  const now = performance.now()
  for (const q of questions) {
    const d = deadlineFrom(q.answerWithinMs, now)
    if (d !== null) table.set(keyOf(kind, core, q.id), d)
  }
}

/** One question of `kind` arrived by itself (an event per question). */
export function noteDeadline(kind: string, core: string, q: Timed): void {
  const d = deadlineFrom(q.answerWithinMs)
  if (d === null) table.delete(keyOf(kind, core, q.id))
  else table.set(keyOf(kind, core, q.id), d)
}

/** The deadline of a question, or null when it has no limit (or none was sent). */
export function deadlineOf(kind: string, core: string | null | undefined, id: number | string): AnswerDeadline {
  return table.get(keyOf(kind, core ?? '', id)) ?? null
}
