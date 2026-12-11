import { readLanguage } from '../lib/preferences'

// Who is signed in (for the pages), with their language choice and the language their browser asks for (what
// "automatic" gives), for the control in the account panel. Does not require a role.
export default defineEventHandler(async (event) => {
  const { auth, db } = await getApp()
  const session = await auth.api.getSession({ headers: event.headers })
  if (!session) throw createError({ statusCode: 401, statusMessage: 'unauthorized' })
  const user = session.user as typeof session.user & { role?: string; twoFactorEnabled?: boolean; banned?: boolean | null }
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    roles: String(user.role ?? '').split(',').map((role) => role.trim()).filter(Boolean),
    twoFactorEnabled: user.twoFactorEnabled === true,
    banned: user.banned === true,
    language: await readLanguage(db, user.id),
    browserLocale: headerLocale(event),
  }
})
