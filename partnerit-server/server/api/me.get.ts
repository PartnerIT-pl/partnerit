// Who is signed in (for the pages). Does not require a role.
export default defineEventHandler(async (event) => {
  const { auth } = await getApp()
  const session = await auth.api.getSession({ headers: event.headers })
  if (!session) throw createError({ statusCode: 401, statusMessage: 'unauthorized' })
  const user = session.user as typeof session.user & { role?: string; twoFactorEnabled?: boolean }
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    roles: String(user.role ?? '').split(',').map((role) => role.trim()).filter(Boolean),
    twoFactorEnabled: user.twoFactorEnabled === true,
  }
})
