import { Refusal } from '../../../../lib/manager/refusal'
import { parseRoles } from '../../../../lib/accounts'

// Changes the roles of a user. Existing access tokens keep their roles until they expire; the next refresh carries the new ones.
export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  const roles = parseRoles((await readBody<{ roles?: string[] }>(event))?.roles)
  if (!roles) throw new Refusal(400, 'invalid_roles', 'invalid roles', 'roles')
  if (id === caller.id && !roles.includes('admin')) throw new Refusal(400, 'cannot_drop_own_admin', 'an administrator cannot remove their own admin role')
  await caller.app.auth.api.setRole({ headers: event.headers, body: { userId: id, role: roles as never } })
  return { id, roles }
}))
