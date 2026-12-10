import { streamState } from '../../lib/sync'

// Where the server's copy of each stream of the calling device stands, so a client that lost its state can resume.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  const state = await streamState(who.app.db, who.principal.deviceId)
  return { v: 1, streams: Object.fromEntries(Object.entries(state).map(([stream, acked]) => [stream, { acked }])) }
})
