// The closes of terminals that did not reach their core (job-byxo). The person closes a tab at once: the tab leaves the
// strip before `terminal_close` is answered. When the core's link is down at that moment, the window refuses the command
// (`core_not_linked`) and the core never hears of it. For an agent's tab that meant the launch went on in the core with
// no tab: the Sessions panel listed it as running, with no tab to show and no way to end it. Such a close is kept here
// and sent again once the core is linked; `terminal_close` of a terminal the core no longer has is no error, so sending
// it twice is harmless.
//
// Only the person's own closes are kept. Tabs the page drops for another reason (the login ended, the workspace screen
// left) are not: the core ends their programs itself, or keeps them by design.
//
// It imports nothing at run time, so that scripts/check-undelivered-closes.mjs can run it in Node.

/** Sends `terminal_close` of terminal `id` to `core` (none: the active core); rejects with the window's error (`{ code }`). */
export type SendClose = (id: string, core: string | null) => Promise<void>

/** The error code by which the window says that the command did not reach the core. */
const NOT_LINKED = 'core_not_linked'

const notLinked = (e: unknown): boolean => typeof e === 'object' && e !== null && (e as { code?: unknown }).code === NOT_LINKED

/** The terminals whose close did not reach their core, by core id. */
const pending = new Map<string, Set<string>>()

/**
 * The person closed the tab of terminal `id` on `core`. Sends the close; one that does not reach the core is kept for
 * {@link resendCloses}. A tab made while no core was active names none: its close goes to the active core and is not
 * kept, as before. Never rejects: the tab is gone already.
 */
export async function closeByPerson(send: SendClose, id: string, core: string | null): Promise<void> {
  try {
    await send(id, core)
  } catch (e) {
    if (!core || !notLinked(e)) return
    const ids = pending.get(core) ?? new Set<string>()
    ids.add(id)
    pending.set(core, ids)
  }
}

/**
 * `core` is linked (again): every close kept for it is sent. A close the core answered, with a result or an error of its
 * own, is done; one that again did not reach it stays for the next link. Never rejects.
 */
export async function resendCloses(send: SendClose, core: string): Promise<void> {
  const ids = pending.get(core)
  if (!ids) return
  for (const id of [...ids]) {
    try {
      await send(id, core)
      ids.delete(id)
    } catch (e) {
      if (notLinked(e)) break
      ids.delete(id)
    }
  }
  if (!ids.size) pending.delete(core)
}

/** The closes still kept for `core` (the check script and the self-test read it). */
export function undeliveredCloses(core: string): string[] {
  return [...(pending.get(core) ?? [])]
}
