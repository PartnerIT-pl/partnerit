import { revokeRefreshTokens } from '../../../../lib/revocation'

// Ends all browser sessions of a user and revokes all their refresh tokens (every device must log in again at the next refresh).
export default defineEventHandler((event) => shaped(event, async () => {
  const caller = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  await caller.app.auth.api.revokeUserSessions({ headers: event.headers, body: { userId: id } })
  const revoked = await revokeRefreshTokens(caller.app.db, { userId: id })
  return { id, refreshTokensRevoked: revoked }
}))
