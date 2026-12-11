import { Refusal } from '../../../../lib/manager/refusal'
import { revokeDevice } from '../../../../lib/devices'

export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin', 'manager'])
  const id = getRouterParam(event, 'id') as string
  if (!(await revokeDevice(caller.app.db, id, caller.id))) throw new Refusal(404, 'not_found', 'device not found')
  return { id, revoked: true }
}))
