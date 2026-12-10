import { eq } from 'drizzle-orm'
import { issueInvitation } from '../../../../lib/accounts'
import { revokeRefreshTokens } from '../../../../lib/revocation'
import { session, twoFactor, user } from '../../../../db/schema'

// Issues a new invitation: the user sets a new password and enrols TOTP again (lost password or lost authenticator).
// Everything the old credentials opened is closed first: browser sessions, refresh tokens and the old TOTP enrolment.
export default defineEventHandler(async (event) => {
  const { app } = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  const [target] = await app.db.select({ email: user.email }).from(user).where(eq(user.id, id))
  if (!target) throw createError({ statusCode: 404, statusMessage: 'not found' })
  await app.db.delete(session).where(eq(session.userId, id))
  await app.db.delete(twoFactor).where(eq(twoFactor.userId, id))
  await app.db.update(user).set({ twoFactorEnabled: false }).where(eq(user.id, id))
  await revokeRefreshTokens(app.db, { userId: id })
  return { invitation: await issueInvitation(app.auth, app.env.baseUrl, target.email) }
})
