import type { H3Event } from 'h3'
import { SYNC_MAX_REQUEST_BYTES, SYNC_TOO_LARGE_DRAIN_MS as TOO_LARGE_DRAIN_MS } from '../../lib/constants'
import { parseBatch, storeBatch, SyncRequestError } from '../../lib/sync'

/** Reads the body and stops as soon as it is larger than the limit: nothing beyond the limit is buffered. */
async function readLimited(event: H3Event): Promise<Buffer> {
  const declared = Number(getRequestHeader(event, 'content-length') ?? 0)
  if (declared > SYNC_MAX_REQUEST_BYTES) throw new SyncRequestError(413, 'request_too_large', `a request is at most ${SYNC_MAX_REQUEST_BYTES} bytes`, { limit: SYNC_MAX_REQUEST_BYTES })
  const chunks: Buffer[] = []
  let total = 0
  // destroyOnReturn: false. Leaving the loop early must not destroy the request and its socket: the 413 answer is still
  // to be written on it (a destroyed socket also made the server's shutdown hook throw when the answer finished).
  for await (const chunk of event.node.req.iterator({ destroyOnReturn: false })) {
    total += (chunk as Buffer).length
    if (total > SYNC_MAX_REQUEST_BYTES) {
      throw new SyncRequestError(413, 'request_too_large', `a request is at most ${SYNC_MAX_REQUEST_BYTES} bytes`, { limit: SYNC_MAX_REQUEST_BYTES })
    }
    chunks.push(chunk as Buffer)
  }
  return Buffer.concat(chunks)
}

/**
 * Answers 413 for a body that is too large and lets the client read the answer. The socket is closed after the answer
 * (`Connection: close`), but closing it while the client is still writing makes the kernel reset the connection, and a
 * reset can reach the client before it has read the answer (it then sees a write error, not the 413). So the answer is
 * written with its length first, the rest of the request is read and discarded for a short time, and only then the
 * response is ended, which closes the socket.
 */
async function replyTooLarge(event: H3Event, error: SyncRequestError): Promise<void> {
  const { req, res } = event.node
  const payload = Buffer.from(JSON.stringify({ v: 1, error: error.code, message: error.message, ...error.extra }))
  res.statusCode = error.status
  res.setHeader('content-type', 'application/json')
  res.setHeader('content-length', payload.length)
  res.setHeader('connection', 'close')
  res.write(payload)
  await new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, TOO_LARGE_DRAIN_MS)
    for (const name of ['end', 'close', 'error'] as const) req.once(name, () => { clearTimeout(timer); resolve() })
    req.resume()
  })
  res.end()
}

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
    const outcome = await storeBatch(who.app.db, { userId: who.principal.userId, deviceId: who.principal.deviceId }, batch)
    if (outcome.gap) {
      return reply(event, 409, { v: 1, error: 'gap', message: `the stream continues at ${outcome.expected}`, stream: batch.stream, expected: outcome.expected, acked: outcome.acked })
    }
    return { v: 1, stream: batch.stream, acked: outcome.acked, results: outcome.results, chain_breaks: outcome.chainBreaks }
  } catch (error) {
    if (error instanceof SyncRequestError) {
      if (error.code === 'request_too_large') return replyTooLarge(event, error)
      return reply(event, error.status, { error: error.code, message: error.message, ...error.extra }, error.status === 413 ? { Connection: 'close' } : {})
    }
    throw error
  }
})
