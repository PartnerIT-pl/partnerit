// Reading a request body without buffering more than a limit, and answering 413 so that the client still reads the answer.
// Structural types only (no h3), so that the plain code can be tested without the framework.
import type { IncomingMessage, ServerResponse } from 'node:http'
import { SYNC_TOO_LARGE_DRAIN_MS } from './constants'

export class BodyTooLarge extends Error {
  constructor(readonly limit: number) {
    super(`a request is at most ${limit} bytes`)
  }
}

/** What `readLimitedBody` needs of a request: its headers and its body as an iterator of chunks. */
export interface BodySource {
  headers: { 'content-length'?: string | string[] | undefined }
  iterator(options?: { destroyOnReturn?: boolean }): AsyncIterableIterator<unknown>
}

/**
 * Reads the body and stops as soon as it is larger than `limit`: nothing beyond the limit is buffered, and a declared
 * Content-Length above it is refused before the first byte is read. Throws `BodyTooLarge`.
 */
export async function readLimitedBody(source: BodySource, limit: number): Promise<Buffer> {
  const declared = Number([source.headers['content-length']].flat()[0] ?? 0)
  if (declared > limit) throw new BodyTooLarge(limit)
  const chunks: Buffer[] = []
  let total = 0
  // destroyOnReturn: false. Leaving the loop early must not destroy the request and its socket: the 413 answer is still
  // to be written on it (a destroyed socket also made the server's shutdown hook throw when the answer finished).
  for await (const chunk of source.iterator({ destroyOnReturn: false })) {
    const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array)
    total += piece.length
    if (total > limit) throw new BodyTooLarge(limit)
    chunks.push(piece)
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
export async function answerTooLarge(node: { req: IncomingMessage; res: ServerResponse }, payload: Record<string, unknown>): Promise<void> {
  const { req, res } = node
  const body = Buffer.from(JSON.stringify(payload))
  res.statusCode = 413
  res.setHeader('content-type', 'application/json')
  res.setHeader('content-length', body.length)
  res.setHeader('connection', 'close')
  res.write(body)
  await new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, SYNC_TOO_LARGE_DRAIN_MS)
    for (const name of ['end', 'close', 'error'] as const) req.once(name, () => { clearTimeout(timer); resolve() })
    req.resume()
  })
  res.end()
}
