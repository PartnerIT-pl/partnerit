import { Refusal } from '../../../lib/manager/refusal'
import { setTicketSeconds, validTicketSeconds } from '../../../lib/settings'
import { MAX_TICKET_SECONDS, MIN_TICKET_SECONDS } from '../../../lib/constants'

// Sets the ticket (access token) lifetime; it applies to tokens issued afterwards.
export default defineEventHandler((event) => shaped(event, async () => {
  const { app } = await requireRole(event, ['admin', 'manager'])
  const seconds = (await readBody<{ seconds?: unknown }>(event))?.seconds
  if (!validTicketSeconds(seconds)) throw new Refusal(400, 'out_of_range', `seconds must be an integer from ${MIN_TICKET_SECONDS} to ${MAX_TICKET_SECONDS}`, 'seconds', { min: MIN_TICKET_SECONDS, max: MAX_TICKET_SECONDS })
  await setTicketSeconds(app.db, seconds)
  return { seconds }
}))
