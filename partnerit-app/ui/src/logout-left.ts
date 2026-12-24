// The cores a logout did not reach (`login.notice.logout_incomplete`): which they are, and the logout tried again. Only
// types are imported, so a script can run this file (scripts/check-core-entries.mjs).
import type { CoreRow } from './api'

/** The cores that still have the login, while the last logout is known to be incomplete. */
export const leftLoggedIn = (notice: string | null | undefined, rows: readonly CoreRow[]): CoreRow[] =>
  notice === 'logout_incomplete' ? rows.filter((r) => r.login?.state === 'signed_in') : []

/**
 * Links the cores that are left and not linked, all at once (one that cannot be reached holds up none of the others), then
 * logs out again: the window's logout goes to every core it holds a link to. Returns the cores that still have the login.
 */
export async function logOutAgain(io: { list: () => Promise<readonly CoreRow[]>; link: (id: string) => Promise<unknown>; logout: () => Promise<unknown> }): Promise<CoreRow[]> {
  const left = (rows: readonly CoreRow[]) => leftLoggedIn('logout_incomplete', rows)
  await Promise.allSettled(left(await io.list()).filter((r) => r.link?.state !== 'linked').map((r) => io.link(r.id)))
  await io.logout()
  return left(await io.list())
}
