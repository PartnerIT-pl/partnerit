import { Refusal } from '../../../../lib/manager/refusal'
import { revokeRefreshTokens } from '../../../../lib/revocation'

export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  if (id === caller.id) throw new Refusal(400, 'cannot_delete_self', 'an administrator cannot delete themselves')
  await revokeRefreshTokens(caller.app.db, { userId: id })
  await caller.app.auth.api.removeUser({ headers: event.headers, body: { userId: id } })
  return { id, deleted: true }
}))
