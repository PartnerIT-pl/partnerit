import { Refusal } from '../../../../lib/manager/refusal'
import { revokeWindowKey } from '../../../../lib/window-keys'

// Revokes a window key: delegations signed with it are refused from now on (the key stays revoked).
export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin', 'manager'])
  const id = getRouterParam(event, 'id') as string
  if (!(await revokeWindowKey(caller.app.db, id, caller.id))) throw new Refusal(404, 'not_found', 'window key not found')
  return { id, revoked: true }
}))
