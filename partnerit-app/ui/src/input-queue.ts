// The queue of the mouse and keyboard events a desktop view sends (desktop-session.ts): the calls go one at a time, in
// order, and events that arrive meanwhile are joined into the next call. No imports, so a script can run it
// (scripts/check-input-queue.mjs).
//
// A call the core refuses because control of the page is just changing hands (`control_changes`: nothing was sent) is
// dropped without a message, and so is what waits behind it. It is never sent again: what is typed may be a password,
// and a moment later the same keys could land in another field, or on a page an agent already works with. The person sees
// that a key did nothing and presses it again.

/** Events in one call. */
const BATCH = 512

/** The kind of a refusal that says control changes hands. */
export const controlChanges = (e: unknown): boolean => (e as { data?: { kind?: unknown } | null } | null)?.data?.kind === 'control_changes'

export interface InputQueue<E> {
  push(events: E[]): void
}

export function inputQueue<E>(io: { send: (batch: E[]) => Promise<unknown>; stopped: () => boolean; sent: (n: number) => void; failed: (e: unknown) => void }): InputQueue<E> {
  let waiting: E[] = []
  let busy = false
  async function drain(): Promise<void> {
    busy = true
    try {
      while (waiting.length && !io.stopped()) {
        const batch = waiting.splice(0, BATCH)
        try {
          await io.send(batch)
          io.sent(batch.length)
        } catch (e) {
          // Refused (control changes hands, the view is not open, the core is not linked): drop what is waiting.
          waiting = []
          if (!controlChanges(e)) io.failed(e)
        }
      }
    } finally {
      busy = false
    }
  }
  return {
    push(events) {
      waiting.push(...events)
      if (!busy) void drain()
    },
  }
}
