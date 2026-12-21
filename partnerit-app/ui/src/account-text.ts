// The signed-in account in words, for the head of the top bar's Menu (AccountHead.vue) and the work mode in the status
// bar (StatusBar.vue), so both say it the same way.
import { activeCore, coreLogin, cores, namedText, throughLabel } from './cores'
import { app } from './state'

type T = (key: string, named?: Record<string, unknown>) => string
type Te = (key: string) => boolean

/** The account's display name, its id when it has none; '' without an account. */
export function accountName(): string {
  const account = app.state?.account
  return account ? account.name || account.id : ''
}

/** The roles under a label ("Roles: administrator, operator"): the Polish role names are spelt as the English ones, and
 *  a bare list read as untranslated (job-4lj.88). '' without roles. */
export function accountRoles(t: T, te: Te): string {
  const names = (app.state?.account?.roles ?? []).map((r) => (te(`role.${r}`) ? t(`role.${r}`) : r))
  if (names.length === 0) return ''
  return t(names.length === 1 ? 'account.role' : 'account.roles', { roles: names.join(', ') })
}

/** Where the account is signed in: through which core, after a single sign-on; else the core in use, when there are
 *  several or it is not this computer's. Null when that says nothing. */
export function accountCore(t: T): string | null {
  const row = activeCore()
  if (!row) return null
  const through = throughLabel(t, coreLogin(row))
  if (through) return namedText(t, 'account.through', row, 'core', { through })
  if (row.transport !== 'local' || (cores.view?.cores.length ?? 0) > 1) return namedText(t, 'account.onCore', row)
  return null
}
