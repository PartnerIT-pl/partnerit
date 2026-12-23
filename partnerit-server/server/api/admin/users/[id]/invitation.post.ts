import { eq } from 'drizzle-orm'
import { Refusal } from '../../../../lib/manager/refusal'
import { closeAccountForInvitation, issueInvitation } from '../../../../lib/accounts'
import { user } from '../../../../db/schema'

// Issues a new invitation: the user sets a new password and enrols TOTP again (lost password or lost authenticator).
// Everything the old credentials opened is closed first (see closeAccountForInvitation): the old password too, so the
// account stays shut until the person has gone through the invitation.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin'])
  const id = getRouterParam(event, 'id') as string
  const [target] = await app.db.select({ email: user.email }).from(user).where(eq(user.id, id))
  if (!target) throw new Refusal(404, 'not_found', 'user not found')
  await closeAccountForInvitation(app.auth, app.db, id)
  return { invitation: await issueInvitation(app.auth, app.env.baseUrl, target.email) }
}))
