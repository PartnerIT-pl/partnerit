// Whose records of a system go when a person deletes it (partnerit-server/server/lib/models/registry.ts, "Who may delete
// for everybody"): a manager, an administrator and the system's creator delete it for everyone; for anyone else only their
// own records go, and the system stays on the server for the others. No imports, so a script can run it
// (scripts/check-window-words.mjs).

/** `all`: it goes for everyone. `mine`: it stays for the others. `unknown`: the core does not say whether the system came
 *  from the server (`adopted`), and such a system names the person who attached it as its creator. */
export type DeleteReach = 'all' | 'mine' | 'unknown'

export function deleteReach(system: { created_by: string; added_by_agent?: unknown; adopted?: boolean }, account: { user_id: string; roles: readonly string[] } | null | undefined): DeleteReach {
  if (account?.roles.some((r) => r === 'admin' || r === 'manager')) return 'all'
  if (system.adopted === true) return 'mine'
  // An agent's name is in the place of the person it worked for, and `user` in the place of a person who was not logged in.
  const by = system.added_by_agent || system.created_by === 'user' ? '' : system.created_by
  if (account && by && by !== account.user_id) return 'mine'
  return system.adopted === false && account ? 'all' : 'unknown'
}
