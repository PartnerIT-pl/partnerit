import { listDevices } from '../../../lib/devices'

export default defineEventHandler(async (event) => {
  const { app } = await requireRole(event, ['admin', 'manager'])
  return listDevices(app.db)
})
