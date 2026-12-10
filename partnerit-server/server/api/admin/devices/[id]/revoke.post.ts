import { revokeDevice } from '../../../../lib/devices'

export default defineEventHandler(async (event) => {
  const caller = await requireRole(event, ['admin', 'manager'])
  const id = getRouterParam(event, 'id') as string
  if (!(await revokeDevice(caller.app.db, id, caller.id))) throw createError({ statusCode: 404, statusMessage: 'not found' })
  return { id, revoked: true }
})
