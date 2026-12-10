// Bans a user: browser sessions end, new sign-ins are refused, and (database hook in lib/auth.ts) refresh tokens are revoked.
export default defineEventHandler(async (event) => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  if (id === caller.id) throw createError({ statusCode: 400, statusMessage: 'an administrator cannot ban themselves' })
  const reason = String((await readBody<{ reason?: string }>(event))?.reason ?? '').slice(0, 200) || undefined
  await caller.app.auth.api.banUser({ headers: event.headers, body: { userId: id, banReason: reason } })
  return { id, banned: true }
})
