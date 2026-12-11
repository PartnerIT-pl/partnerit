import { listUsers } from '../../../lib/manager/accounts'

// GET /api/admin/users: the accounts. Role: admin.
// Query (all optional): q (part of the name or the address, any case), role (admin, manager, operator), state (active,
//   pending: no second factor yet, banned), sort (name, email, created; default name), order (default asc), page, limit (1 to 200; default 50).
// Answer: {"v":1, "items":[{id, email, name, roles, banned, banReason (what the administrator typed when banning, else null),
//   banExpires, twoFactorEnabled, createdAt}], page, limit, total, sort, order}.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin'])
  return listUsers(app.db, getQuery(event))
}))
