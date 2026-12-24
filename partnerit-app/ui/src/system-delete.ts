// Whose records of a system go when a person deletes it (partnerit-server/server/lib/models/registry.ts, "Who may delete
// for everybody"): a manager, an administrator and the system's creator delete it for everyone; for anyone else only their
// own records go, and the system stays on the server for the others. No imports, so a script can run it
// (scripts/check-window-words.mjs).

/** `all`: it goes for everyone. `mine`: it stays for the others. `unknown`: the core does not say whether the system came
 *  from the server (`adopted`), and such a system names the person who attached it as its creator. */
export type DeleteReach = 'all' | 'mine' | 'unknown'

type Account = { user_id: string; roles: readonly string[] } | null | undefined

/** The entry of a host, a cluster or a cloud account: the core does not say who created it on the server first, so the
 *  question can only say what happens in either case, unless the person's role decides. */
export const deletesForAll = (account: Account): boolean => Boolean(account?.roles.some((r) => r === 'admin' || r === 'manager'))

export function deleteReach(system: { created_by: string; added_by_agent?: unknown; adopted?: boolean }, account: Account): DeleteReach {
  if (deletesForAll(account)) return 'all'
  if (system.adopted === true) return 'mine'
  // An agent's name is in the place of the person it worked for, and `user` in the place of a person who was not logged in.
  const by = system.added_by_agent || system.created_by === 'user' ? '' : system.created_by
  if (account && by && by !== account.user_id) return 'mine'
  return system.adopted === false && account ? 'all' : 'unknown'
}
