import { BadRequest, lookup, parseLookup } from '../../../lib/registry'
import { answerTooLarge, BodyTooLarge, readLimitedBody } from '../../../lib/body-limit'

const MAX_BODY = 64 * 1024

// POST /api/sync/registry/lookup: which systems of the organisation hold a host with one of these fingerprints. Any
// user with a registered device (a bearer access token, as the other sync routes).
// Body: {"v":1, "fingerprints":[{"kind":"ssh-host-key"|"rdp-certificate"|"k8s-cluster"|"cloud-account", "value":"SHA256:…", "algorithm"?}] (0 to 20),
//   "machine_name"?: "web01", "cluster"?: {"address":"api.example.test:6443", "authority":"SHA256:…"}}. A fingerprint finds only a record of its own
//   kind (a cluster is never taken for a machine). `cluster` is for a cluster whose UID could not be read: it matches a cluster that has the
//   address and the certificate authority together (an address alone, an authority alone or a loopback address find nothing). Without
//   fingerprints, `cluster` is required.
// Answer: {"v":1, "systems":[{system_id, name, prefix, areas (the system groups, a list), collision (the prefix is used by another system; a machine in
//   several systems is no collision), hosts (a host record is listed under each system it is placed in; the most recently seen first, ties by host id):[{host_id, record_kind (host|cluster|cloud_account), provider (aws|azure|gcp|null), machine_name, same_machine_name (null when either is unknown, always null for a cluster or an account: its name is a label),
//   matched:[{kind, value}], matched_by (fingerprint|address_and_authority: the second is a candidate, the cluster's identity is not confirmed), last_seen_at, last_seen_by:{user:{id,name}|null, device:{id,name}|null}}]}]} (at most 20
//   systems, the most recently seen first; an empty list when nothing matches). 400 for a malformed body.
export default defineEventHandler(async (event) => {
  const who = await requireDevice(event)
  if ('answer' in who) return who.answer
  // The limit holds while the body is read, so a request with no Content-Length (chunked) is cut off too.
  let raw: Buffer
  try {
    raw = await readLimitedBody(event.node.req, MAX_BODY)
  } catch (error) {
    if (!(error instanceof BodyTooLarge)) throw error
    await answerTooLarge(event.node, { error: 'request_too_large', message: `a lookup is at most ${MAX_BODY} bytes` })
    return
  }
  let body: unknown
  try {
    body = JSON.parse(raw.toString('utf8'))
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
