import { revokeRefreshTokens } from '../../../../lib/revocation'

export default defineEventHandler(async (event) => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  if (id === caller.id) throw createError({ statusCode: 400, statusMessage: 'an administrator cannot delete themselves' })
  await revokeRefreshTokens(caller.app.db, { userId: id })
  await caller.app.auth.api.removeUser({ headers: event.headers, body: { userId: id } })
  return { id, deleted: true }
})
