import { userDetail } from '../../../../lib/manager/accounts'

// GET /api/admin/users/<id>: one account, as a row of GET /api/admin/users (with "v": 1). Role: admin. 404 for an unknown id.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin'])
  return userDetail(app.db, pathParam(event, 'id'))
}))
