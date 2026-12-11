import { Refusal } from '../../../lib/manager/refusal'
import { createUserForInvitation, issueInvitation, parseRoles } from '../../../lib/accounts'

// Creates a user. The response carries an invitation link, never a password: the user chooses their own at the link.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin'])
  const body = await readBody<{ email?: string; name?: string; roles?: string[] }>(event)
  const email = String(body?.email ?? '').trim().toLowerCase()
  const name = String(body?.name ?? '').trim() || email
  const roles = parseRoles(body?.roles ?? ['operator'])
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new Refusal(400, 'invalid_email', 'invalid email', 'email')
  if (!roles) throw new Refusal(400, 'invalid_roles', 'invalid roles', 'roles')
  const user = await createUserForInvitation(app.auth, event.headers, { email, name, roles })
  const invitation = await issueInvitation(app.auth, app.env.baseUrl, email)
  return { user: { id: user.id, email: user.email, name: user.name, roles }, invitation }
}))
