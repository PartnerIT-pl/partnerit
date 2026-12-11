import { BadRequest, lookup, parseLookup } from '../../../lib/registry'

const MAX_BODY = 64 * 1024

// POST /api/sync/registry/lookup: which systems of the organisation hold a host with one of these fingerprints. Any
// user with a registered device (a bearer access token, as the other sync routes).
// Body: {"v":1, "fingerprints":[{"kind":"ssh-host-key"|"rdp-certificate", "value":"SHA256:…", "algorithm"?}] (1 to 20),
//   "machine_name"?: "web01"}.
// Answer: {"v":1, "systems":[{system_id, name, prefix, area, collision (the prefix is used by another system; a machine in
//   several systems is no collision), hosts (a host record is listed under each system it is placed in; the most recently seen first, ties by host id):[{host_id, machine_name, same_machine_name (null when either is unknown),
//   matched:[{kind, value}], last_seen_at, last_seen_by:{user:{id,name}|null, device:{id,name}|null}}]}]} (at most 20
//   systems, the most recently seen first; an empty list when nothing matches). 400 for a malformed body.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  if (Number(getRequestHeader(event, 'content-length') ?? 0) > MAX_BODY) return reply(event, 413, { error: 'request_too_large', message: `a lookup is at most ${MAX_BODY} bytes` })
  let body: unknown
  try {
    const raw = await readRawBody(event, 'utf8')
    if ((raw ?? '').length > MAX_BODY) return reply(event, 413, { error: 'request_too_large', message: `a lookup is at most ${MAX_BODY} bytes` })
    body = JSON.parse(raw ?? '')
  } catch {
    return reply(event, 400, { error: 'invalid_json', message: 'the body is not valid JSON' })
  }
  try {
    return await lookup(who.app.db, parseLookup(body))
  } catch (error) {
    if (error instanceof BadRequest) return reply(event, 400, { error: 'invalid_request', message: error.message })
    throw error
  }
})
