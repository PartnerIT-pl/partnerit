import { desc } from 'drizzle-orm'
import { user } from '../../../db/schema'

export default defineEventHandler(async (event) => {
  const { app } = await requireRole(event, ['admin'])
  const rows = await app.db
    .select({ id: user.id, email: user.email, name: user.name, role: user.role, banned: user.banned, twoFactorEnabled: user.twoFactorEnabled, createdAt: user.createdAt })
    .from(user)
    .orderBy(desc(user.createdAt))
  return rows.map(({ role, ...rest }) => ({ ...rest, roles: String(role ?? '').split(',').filter(Boolean) }))
})
