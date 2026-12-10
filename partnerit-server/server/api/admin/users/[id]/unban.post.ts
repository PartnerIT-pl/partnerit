// Lifts a ban. Refresh tokens revoked by the ban stay revoked: the user signs in again.
export default defineEventHandler(async (event) => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  await caller.app.auth.api.unbanUser({ headers: event.headers, body: { userId: id } })
  return { id, banned: false }
})
