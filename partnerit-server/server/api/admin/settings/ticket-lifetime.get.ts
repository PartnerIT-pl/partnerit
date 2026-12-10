import { getTicketSeconds } from '../../../lib/settings'
import { MAX_TICKET_SECONDS, MIN_TICKET_SECONDS } from '../../../lib/constants'

export default defineEventHandler(async (event) => {
  const { app } = await requireRole(event, ['admin', 'manager'])
  return { seconds: await getTicketSeconds(app.db), min: MIN_TICKET_SECONDS, max: MAX_TICKET_SECONDS }
})
