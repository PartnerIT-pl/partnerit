import type { H3Event } from 'h3'
import { answerTooLarge, BodyTooLarge, readLimitedBody } from '../../lib/body-limit'
import { SYNC_MAX_REQUEST_BYTES } from '../../lib/constants'
import { AuthFailure } from '../../lib/resource-auth'
import { parseBatch, storeBatch, SyncRequestError } from '../../lib/sync'

/** The body, read up to the limit of a request; 413 as a `SyncRequestError` for more. */
async function readLimited(event: H3Event): Promise<Buffer> {
  try {
    return await readLimitedBody(event.node.req, SYNC_MAX_REQUEST_BYTES)
  } catch (error) {
    if (error instanceof BodyTooLarge) throw new SyncRequestError(413, 'request_too_large', `a request is at most ${SYNC_MAX_REQUEST_BYTES} bytes`, { limit: SYNC_MAX_REQUEST_BYTES })
    throw error
  }
}

/** Answers 413 for a body that is too large and lets the client read the answer (see `answerTooLarge`). */
const replyTooLarge = (event: H3Event, error: SyncRequestError) => answerTooLarge(event.node, { v: 1, error: error.code, message: error.message, ...error.extra })

// Uploads one stream's items. See server/lib/sync.ts for the wire format and the rules.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  try {
    let body: unknown
    try {
      body = JSON.parse((await readLimited(event)).toString('utf8'))
    } catch (error) {
      if (error instanceof SyncRequestError) throw error
      throw new SyncRequestError(400, 'invalid_json', 'the body is not valid JSON')
    }
    const batch = parseBatch(body)
    const outcome = await storeBatch(who.app.db, { userId: who.principal.userId, deviceId: who.principal.deviceId, recheck: { issuedAt: who.principal.issuedAt } }, batch)
    if (outcome.gap) {
      return reply(event, 409, { v: 1, error: 'gap', message: `the stream continues at ${outcome.expected}`, stream: batch.stream, expected: outcome.expected, acked: outcome.acked })
    }
    return {
      v: 1, stream: batch.stream, acked: outcome.acked, results: outcome.results, chain_breaks: outcome.chainBreaks,
      // Systems the batch is about that were deleted on the server; present only when there is one.
      ...(outcome.deletedSystems.length > 0 ? { deleted_systems: outcome.deletedSystems.map((d) => ({ system_id: d.systemId, deleted_at: d.deletedAt.toISOString() })) } : {}),
    }
  } catch (error) {
    // The device was revoked or the user disabled while the body was read: the same answer as at the start of the request, nothing stored.
    if (error instanceof AuthFailure) return refusedAnswer(event, error)
    if (error instanceof SyncRequestError) {
      if (error.code === 'request_too_large') return replyTooLarge(event, error)
      return reply(event, error.status, { error: error.code, message: error.message, ...error.extra }, error.status === 413 ? { Connection: 'close' } : {})
    }
    throw error
  }
})
