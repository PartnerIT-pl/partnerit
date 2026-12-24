// The cores a logout did not reach (`login.notice.logout_incomplete`): which they are, and the logout tried again. Only
// types are imported, so a script can run this file (scripts/check-core-entries.mjs).
import type { CoreRow } from './api'

/** The cores that still have the login after an incomplete logout, as the window marks them. A row's `login` does not say it:
 *  it is absent while the core is linked again. */
export const leftLoggedIn = (rows: readonly CoreRow[]): CoreRow[] => rows.filter((r) => r.logout_left)

/** How long one attempt waits for the links: a slow sign-in over SSH or RDP fits, and a core that does not answer ends it. */
const LINK_LIMIT_MS = 60_000
const LOOK_MS = 250

const tryOf = (row?: CoreRow): number | null => (row?.link?.state === 'failed' ? (row.link.reconnect?.attempt ?? null) : null)

/** Whether the link asked for came up or failed. `before`: the try the window was waiting for when it was asked; a later
 *  number means that this one failed. */
function settled(row: CoreRow | undefined, before: number | null): boolean {
  if (!row || row.link?.state === 'linked') return true
  if (row.link?.state !== 'failed') return false
  const now = tryOf(row)
  return now === null || (before !== null && now !== before)
}

export interface LogoutIo {
  list: () => Promise<readonly CoreRow[]>
  /** Starts linking a core; it is not linked yet when this resolves. */
  link: (id: string) => Promise<unknown>
  logout: () => Promise<unknown>
  /** For the script. */
  sleep?: (ms: number) => Promise<unknown>
}

/**
 * Links the cores that are left and not linked, all at once, waits until each link is up or has failed, then logs out
 * again: the window's logout goes to every core it holds a link to. Returns the cores that still have the login.
 */
export async function logOutAgain({ list, link, logout, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) }: LogoutIo): Promise<CoreRow[]> {
  const asked = leftLoggedIn(await list()).filter((r) => r.link?.state !== 'linked')
  const tries = await Promise.allSettled(asked.map((r) => link(r.id)))
  const waiting = asked.filter((_, i) => tries[i].status === 'fulfilled')
  for (let waited = 0; waiting.length && waited < LINK_LIMIT_MS; waited += LOOK_MS) {
    const rows = await list()
    if (waiting.every((w) => settled(rows.find((r) => r.id === w.id), tryOf(w)))) break
    await sleep(LOOK_MS)
  }
  await logout()
  return leftLoggedIn(await list())
}
