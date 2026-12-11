// End-to-end scenarios of the synchronisation intake (POST /api/sync/batch, GET /api/sync/state, /items, /flags)
// against a running production build (started by tests/e2e.sh). One PASS/FAIL line per assertion.
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { request } from 'node:http'
import { ADMIN_EMAIL, ADMIN_PASSWORD, sealAudit } from './lib/fake.mjs'
import { makeClient } from './lib/client.mjs'

const B = process.env.E2E_BASE_URL
const ADMIN_SECRET = readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim()
let fails = 0
const check = (ok, message, detail = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`); if (!ok) fails++ }
const sha = (value) => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex')
const { http, signIn, createUser, registerDevice, login } = makeClient(B)

const bearer = (token) => ({ authorization: `Bearer ${token}` })
const post = (token, stream, items, extra = {}) => http('POST', '/api/sync/batch', { headers: bearer(token), json: { v: 1, stream, items, ...extra } })
const item = (number, payload, hash) => ({ number, sha256: hash ?? sha(payload), payload })
const incident = (n, extra = {}) => ({ incident_id: `inc-${n}`, state: 'open', ...extra })
const incidents = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => item(from + i, incident(from + i)))
const state = (token) => http('GET', '/api/sync/state', { headers: bearer(token) })

// ---- accounts: an administrator, a manager, two operators, and a few users to disable ----
const adminJar = await signIn(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_SECRET)
const alice = await createUser(adminJar, 'sync-alice@example.invalid', ['manager', 'operator'])
const opie = await createUser(adminJar, 'sync-opie@example.invalid', ['operator'])
const rolf = await createUser(adminJar, 'sync-rolf@example.invalid', ['operator'])
const rita = await createUser(adminJar, 'sync-rita@example.invalid', ['operator'])
const carol = await createUser(adminJar, 'sync-carol@example.invalid', ['operator'])
const sessions = { alice: await signIn(alice.email, 'test-only-fake-user-password-9', alice.secret), opie: await signIn(opie.email, 'test-only-fake-user-password-9', opie.secret) }

async function enrol(name, user) {
  const deviceId = await registerDevice(name)
  const tokens = await login({ deviceId, email: user.email, secret: user.secret })
  return { deviceId, token: tokens.access_token }
}
const devA = await enrol('sync-alice-laptop', alice)
const devO = await enrol('sync-opie-laptop', opie)

// ---- the token as a resource server ----
const noToken = await http('GET', '/api/sync/state')
check(noToken.status === 401 && noToken.data?.error === 'missing_token' && /^Bearer realm=/.test(noToken.headers.get('www-authenticate') ?? ''), 'no token: 401 missing_token with WWW-Authenticate', `${noToken.status} ${noToken.text.slice(0, 80)}`)
const garbage = await state('not-a-token')
check(garbage.status === 401 && garbage.data?.error === 'invalid_token' && (garbage.headers.get('www-authenticate') ?? '').includes('error="invalid_token"'), 'a garbage token: 401 invalid_token with WWW-Authenticate error', `${garbage.status} ${garbage.text.slice(0, 80)}`)
const [head, body] = devA.token.split('.')
const realKid = JSON.parse(Buffer.from(head, 'base64url').toString()).kid
const forgedKey = generateKeyPairSync('ed25519')
const forgedHead = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid: realKid })).toString('base64url')
const forged = `${forgedHead}.${body}.${sign(null, Buffer.from(`${forgedHead}.${body}`), forgedKey.privateKey).toString('base64url')}`
check((await state(forged)).status === 401, 'a token with the real key id, the real claims and a signature of another key: 401')
const claims = JSON.parse(Buffer.from(body, 'base64url').toString())
const swapped = `${head}.${Buffer.from(JSON.stringify({ ...claims, sub: opie.id })).toString('base64url')}.${devA.token.split('.')[2]}`
check((await state(swapped)).status === 401, 'a token whose subject was changed after signing: 401')
const noneHead = Buffer.from(JSON.stringify({ alg: 'none', kid: realKid })).toString('base64url')
check((await state(`${noneHead}.${body}.`)).status === 401, 'a token with alg=none and no signature: 401')
check((await http('POST', '/api/sync/batch', { json: { v: 1, stream: 'incidents', items: incidents(1, 1) } })).status === 401, 'an upload without a token: 401 and nothing stored')
const initial = await state(devA.token)
check(initial.status === 200 && Object.values(initial.data?.streams ?? {}).every((s) => s.acked === 0) && Object.keys(initial.data?.streams ?? {}).sort().join() === 'audit,beads,incidents,kb,registry',
  'a valid token: the state lists the four streams, all at 0', initial.text)

// ---- store, repeat, conflict, overlap, gap ----
const first = await post(devA.token, 'incidents', incidents(1, 3))
check(first.status === 200 && first.data.acked === 3 && first.data.results.every((r) => r.status === 'stored'), 'items 1-3 are stored and acked=3', first.text.slice(0, 200))
const again = await post(devA.token, 'incidents', incidents(1, 3))
check(again.status === 200 && again.data.acked === 3 && again.data.results.every((r) => r.status === 'duplicate'), 'the same batch sent twice: every item is acknowledged as already stored')
const differing = await post(devA.token, 'incidents', [item(2, incident(2, { state: 'closed' }))])
check(differing.status === 200 && differing.data.results[0].status === 'conflict' && differing.data.results[0].stored_sha256 === sha(incident(2)) && differing.data.results[0].offered_sha256 === sha(incident(2, { state: 'closed' })) && differing.data.acked === 3,
  'a repeat with a different hash is reported as a conflict with both hashes', differing.text.slice(0, 200))
await post(devA.token, 'incidents', [item(2, incident(2, { state: 'closed' }))])
const stored2 = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=incidents&after=1&limit=1`, { jar: sessions.alice })
check(stored2.data?.items?.[0]?.number === 2 && stored2.data.items[0].sha256 === sha(incident(2)) && stored2.data.items[0].payload.state === 'open', 'the conflicting repeat did not overwrite the stored item')
const flags1 = await http('GET', '/api/sync/flags?kind=conflict&device=' + devA.deviceId, { jar: sessions.alice })
check(flags1.data?.items?.length === 1 && flags1.data.total === 1 && flags1.data.items[0].number === 2 && flags1.data.items[0].detail.offered_sha256 === sha(incident(2, { state: 'closed' })) && flags1.data.items[0].detail.stored_sha256 === sha(incident(2)),
  'the conflict is recorded once (both hashes), also when the client retries it', JSON.stringify(flags1.data).slice(0, 200))
const overlap = await post(devA.token, 'incidents', incidents(3, 5))
check(overlap.status === 200 && overlap.data.acked === 5 && overlap.data.results.map((r) => r.status).join() === 'duplicate,stored,stored', 'a batch that overlaps stored numbers stores only the new ones', overlap.text.slice(0, 200))
const gap = await post(devA.token, 'incidents', incidents(9, 10))
check(gap.status === 409 && gap.data.error === 'gap' && gap.data.expected === 6 && gap.data.acked === 5, 'a batch that leaves a gap is refused with 409 and the expected number', gap.text)
check((await state(devA.token)).data.streams.incidents.acked === 5, 'after the refused gap nothing was stored (state acked=5)')
const items5 = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=incidents`, { jar: sessions.alice })
check(items5.data?.items?.map((i) => i.number).join() === '1,2,3,4,5' && items5.data.items[0].subject === 'inc-1' && items5.data.items.every((i) => i.user === alice.id), 'the stored items are indexed by incident id and carry device, user and time')

// the same batch from two requests at once is stored once
const [c1, c2] = await Promise.all([post(devA.token, 'incidents', incidents(6, 20)), post(devA.token, 'incidents', incidents(6, 20))])
const statuses = [...c1.data.results, ...c2.data.results].reduce((acc, r) => ({ ...acc, [r.status]: (acc[r.status] ?? 0) + 1 }), {})
check(c1.status === 200 && c2.status === 200 && statuses.stored === 15 && statuses.duplicate === 15, 'two simultaneous uploads of the same batch: every item stored exactly once', JSON.stringify(statuses))
const all = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=incidents&limit=500`, { jar: sessions.alice })
check(all.data?.items?.length === 20 && all.data.items.every((i, k) => i.number === k + 1), 'the stream holds numbers 1-20 once each, in order')

// ---- limits ----
const tooMany = await post(devA.token, 'incidents', Array.from({ length: 501 }, (_, i) => item(21 + i, incident(21 + i))))
check(tooMany.status === 413 && tooMany.data.error === 'batch_too_large', 'more than 500 items: 413 batch_too_large')
const bigItem = await post(devA.token, 'incidents', [item(21, incident(21, { note: 'x'.repeat(300 * 1024) }))])
check(bigItem.status === 413 && bigItem.data.error === 'item_too_large' && bigItem.data.number === 21, 'an item over 256 KiB: 413 item_too_large with its number')
const declared = await http('POST', '/api/sync/batch', { headers: bearer(devA.token), body: Buffer.alloc(5 * 1024 * 1024, 32), json: undefined })
check(declared.status === 413 && declared.data?.error === 'request_too_large', 'a body of 5 MiB: 413 request_too_large', `${declared.status} ${declared.text.slice(0, 80)}`)
const streamed = await new Promise((resolve) => {
  const req = request(`${B}/api/sync/batch`, { method: 'POST', headers: { ...bearer(devA.token), 'content-type': 'application/json', 'transfer-encoding': 'chunked' } }, (res) => {
    let text = ''
    res.on('data', (c) => { text += c })
    res.on('end', () => resolve({ status: res.statusCode, text, sent }))
  })
  let sent = 0
  // The server answers 413 and then reads on for a moment (replyTooLarge in the intake endpoint), so the answer always
  // arrives; the client stops sending as soon as it has it.
  let answered = false
  req.on('response', () => { answered = true })
  req.on('error', () => resolve({ status: 0, text: 'connection error', sent }))
  const chunk = Buffer.alloc(64 * 1024, 32)
  const pump = () => {
    // The limit is 4 MiB: a server that stops reading and answers makes the client stop long before 64 MiB.
    while (sent < 64 * 1024 * 1024 && !req.destroyed && !answered) {
      sent += chunk.length
      if (!req.write(chunk)) { req.once('drain', pump); return }
    }
    req.end()
  }
  pump()
})
check(streamed.status === 413 && streamed.sent < 32 * 1024 * 1024, 'a chunked body without a length is cut off while it is read (413 after less than 32 MiB)', `${streamed.status} sent=${streamed.sent}`)
check((await post(devA.token, 'secrets', incidents(21, 21))).data?.error === 'unknown_stream', 'a stream outside the allow list: 400 unknown_stream')
const notJson = await http('POST', '/api/sync/batch', { headers: { ...bearer(devA.token), 'content-type': 'application/json' }, body: '{nope' })
check(notJson.status === 400 && notJson.data?.error === 'invalid_json' && notJson.data.v === 1 && typeof notJson.data.message === 'string', 'a body that is not JSON: 400 invalid_json, in the API\'s one error shape {v, error, message}')
check(noToken.data?.v === 1 && typeof noToken.data.message === 'string' && declared.data?.v === 1, 'the 401 and 413 answers have the same shape ({v, error, message})')
const itemsBad = await http('GET', '/api/sync/items?stream=nonsense', { jar: sessions.alice })
check(itemsBad.status === 400 && itemsBad.data?.v === 1 && itemsBad.data.error === 'invalid_request' && typeof itemsBad.data.message === 'string', 'a refused read of /api/sync/items answers in the same shape', itemsBad.text.slice(0, 200))
check((await state(devA.token)).data.streams.incidents.acked === 20, 'none of the refused requests stored anything')

// ---- audit chain ----
const auditDevice = devA.deviceId
const genesis = sha(`partnerit-audit-genesis-v1:${auditDevice}`)
let prevHash = genesis
const audit = (seq, { prev, device = auditDevice, tamper } = {}) => {
  const record = sealAudit({ v: 1, seq, prev: prev ?? prevHash, ts: '2026-12-07T00:00:00.000Z', device, user: alice.id, kind: 'tool_call_started', data: { tool: 'tmux_ssh_run' } })
  prevHash = record.hash
  // `tamper` changes the record after it was sealed: the chain link holds, the content is no longer the one that was hashed.
  return item(seq, tamper ? tamper(record) : record)
}
const a1 = await post(devA.token, 'audit', [audit(1), audit(2), audit(3)])
check(a1.status === 200 && a1.data.acked === 3 && a1.data.chain_breaks.length === 0, 'audit: a first batch that starts at the genesis value and links up has no chain break', a1.text.slice(0, 200))
const a2 = await post(devA.token, 'audit', [audit(4), audit(5)])
check(a2.status === 200 && a2.data.acked === 5 && a2.data.chain_breaks.length === 0, 'audit: the chain is checked across batches (the second batch continues the first)', a2.text.slice(0, 200))
const a3 = await post(devA.token, 'audit', [audit(6), audit(7, { prev: sha('some other record') }), audit(8)])
check(a3.status === 200 && a3.data.acked === 8 && a3.data.chain_breaks.join() === '7' && a3.data.results.every((r) => r.status === 'stored'),
  'audit: a record whose prev is not the previous hash is stored and reported as chain_break 7; the next record that links to it is fine', a3.text.slice(0, 240))
const breaks = await http('GET', `/api/sync/flags?kind=chain_break&device=${auditDevice}`, { jar: sessions.alice })
check(breaks.data?.items?.length === 1 && breaks.data.items[0].number === 7 && breaks.data.items[0].detail.reason === 'broken_link', 'audit: the break is visible to a manager with its number and reason', JSON.stringify(breaks.data).slice(0, 200))
const auditItems = await http('GET', `/api/sync/items?device=${auditDevice}&stream=audit`, { jar: sessions.alice })
check(auditItems.data?.items?.length === 8 && auditItems.data.items[6].payload.prev === sha('some other record'), 'audit: the broken record itself is kept as evidence')
// A record whose body was changed after its hash was made: the link to the record before holds, the content is not the hashed one.
const a4 = await post(devA.token, 'audit', [audit(9), audit(10, { tamper: (r) => ({ ...r, data: { tool: 'tmux_ssh_connect' } }) }), audit(11)])
check(a4.status === 200 && a4.data.acked === 11 && a4.data.chain_breaks.join() === '10' && a4.data.results.every((r) => r.status === 'stored'),
  'audit: a record whose body does not hash to its hash is stored and flagged (chain_break 10), the record after it is fine', a4.text.slice(0, 240))
const hashBreaks = await http('GET', `/api/sync/flags?kind=chain_break&device=${auditDevice}`, { jar: sessions.alice })
const hashFlag = hashBreaks.data?.items?.find((f) => f.number === 10)
check(hashBreaks.data?.items?.length === 2 && hashFlag?.detail.reason === 'bad_hash', 'audit: the flag of the changed record says bad_hash', JSON.stringify(hashBreaks.data).slice(0, 300))
const stub = (seq) => ({ ...audit(seq).payload, data: {}, withheld: { reason: 'oversized', bytes: 999999 } })
const a5 = await post(devA.token, 'audit', [item(12, stub(12))])
check(a5.status === 200 && a5.data.chain_breaks.length === 0, 'audit: a stub (data withheld by the application) cannot be recomputed and is not flagged', a5.text.slice(0, 200))
const badStart = await post(devO.token, 'audit', [audit(1, { prev: sha('not the genesis'), device: devO.deviceId })])
check(badStart.data?.chain_breaks?.join() === '1', 'audit: the first record of a device that does not start at the genesis value is flagged')
prevHash = sha('x')
const wrongDevice = await post(devO.token, 'audit', [audit(2, { prev: badStart.data && sha('irrelevant'), device: 'some-other-device' })])
check(wrongDevice.data?.chain_breaks?.join() === '2', 'audit: a record that names another device is flagged')
const malformed = await post(devO.token, 'audit', [item(3, { seq: 3, kind: 'x' })])
check(malformed.status === 200 && malformed.data.chain_breaks.join() === '3', 'audit: a record without prev/hash is stored and flagged as malformed')

// ---- beads, kb ----
const snap = { database_id: 'db-fake-1', kind: 'snapshot', seq: 40, issues: [{ id: 'partnerit-1' }] }
const b1 = await post(devA.token, 'beads', [item(1, { database_id: 'db-fake-1', kind: 'event', seq: 1, op: 'create' }), item(2, snap), item(3, { database_id: 'db-fake-1', kind: 'event', seq: 41, op: 'update' })])
check(b1.status === 200 && b1.data.acked === 3, 'beads: events and a snapshot are stored')
const bItems = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=beads`, { jar: sessions.alice })
check(bItems.data?.items?.[1]?.kind === 'snapshot' && bItems.data.items[1].subject === 'db-fake-1' && bItems.data.items[1].object === '40' && bItems.data.items[2].object === '41', 'beads: the snapshot is marked (kind=snapshot) and indexed by database id and journal sequence')
const k1 = await post(devA.token, 'kb', [item(1, { system_id: 'sys-1', fact_id: 'f-1', kind: 'fact' }), item(2, { system_id: 'sys-1', document_id: 'd-1', kind: 'document_version' })])
const kItems = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=kb`, { jar: sessions.alice })
check(k1.data?.acked === 2 && kItems.data.items.map((i) => `${i.subject}/${i.object}`).join() === 'sys-1/f-1,sys-1/d-1', 'kb: items are indexed by system id and fact or document id')

// ---- secret_suspected ----
const pem = { incident_id: 'inc-pem', text: 'x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfake' }
const withSecret = await post(devA.token, 'incidents', [item(21, incident(21)), item(22, pem), item(23, incident(23, { access_token: 'fake-token-value-0123456789' }))])
check(withSecret.status === 200 && withSecret.data.acked === 23 && withSecret.data.results.map((r) => `${r.status}${r.rule ? ':' + r.rule : ''}`).join() === 'stored,rejected:private_key_block,rejected:token_field',
  'secret_suspected: an unredacted private key block and a token field are rejected with the rule name, the rest is stored', withSecret.text.slice(0, 300))
const rejectedRow = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=incidents&after=21&limit=2`, { jar: sessions.alice })
check(rejectedRow.data?.items?.length === 2 && rejectedRow.data.items.every((i) => i.payload === null && i.rejected_rule) && !JSON.stringify(rejectedRow.data).includes('OPENSSH') && !JSON.stringify(rejectedRow.data).includes('fake-token-value'),
  'secret_suspected: the payload is not stored (the row keeps the number and the rule only)')
const secretFlags = await http('GET', '/api/sync/flags?kind=secret_suspected', { jar: sessions.alice })
check(secretFlags.data?.items?.some((f) => f.number === 22 && f.detail.rule === 'private_key_block') && !JSON.stringify(secretFlags.data).includes('OPENSSH'), 'secret_suspected: the manager sees the flag with the rule name and no content')
const retry = await post(devA.token, 'incidents', [item(22, pem)])
check(retry.data?.results?.[0]?.status === 'rejected', 'secret_suspected: sending the same rejected item again gives the same answer')

// ---- the read side by role ----
await post(devO.token, 'incidents', [item(1, { incident_id: 'inc-opie-1' })])
const asAdmin = await http('GET', '/api/sync/items?stream=incidents&limit=500', { jar: adminJar })
check(asAdmin.status === 200 && [devA.deviceId, devO.deviceId].every((d) => asAdmin.data.items.some((i) => i.device === d)), 'read side: the administrator sees the items of every device')
const asManager = await http('GET', '/api/sync/items?stream=incidents&limit=500', { jar: sessions.alice })
check(asManager.status === 200 && [devA.deviceId, devO.deviceId].every((d) => asManager.data.items.some((i) => i.device === d)), 'read side: a manager sees the items of every device')
const asOperator = await http('GET', '/api/sync/items?stream=incidents&limit=500', { jar: sessions.opie })
check(asOperator.status === 200 && asOperator.data.items.length === 1 && asOperator.data.items[0].user === opie.id, 'read side: an operator sees only the items they uploaded')
const operatorOther = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=incidents`, { jar: sessions.opie })
check(operatorOther.status === 200 && operatorOther.data.items.length === 0, "read side: an operator asking for another user's device gets nothing")
const opieFlags = await http('GET', '/api/sync/flags?limit=500', { jar: sessions.opie })
const allFlags = await http('GET', '/api/sync/flags?limit=500', { jar: sessions.alice })
check(opieFlags.status === 200 && opieFlags.data?.total > 0 && opieFlags.data.items.length === opieFlags.data.total && opieFlags.data.items.every((f) => f.user?.id === opie.id && f.device?.id === devO.deviceId && f.device.name === 'sync-opie-laptop') &&
  allFlags.data?.total > opieFlags.data.total, 'read side: an operator reads only the flags of their own uploads, with the names of the device and the user', JSON.stringify(opieFlags.data?.items?.[0]))
const flagPage1 = await http('GET', '/api/sync/flags?limit=1', { jar: sessions.alice })
const flagPage2 = await http('GET', '/api/sync/flags?limit=1&page=2', { jar: sessions.alice })
check(flagPage1.data?.items?.length === 1 && flagPage1.data.total === allFlags.data.total && flagPage1.data.page === 1 && flagPage2.data?.page === 2 && flagPage2.data.items[0]?.id < flagPage1.data.items[0].id, 'the flags are paged with a total, newest first', JSON.stringify([flagPage1.data?.total, flagPage2.data?.items?.[0]?.id, flagPage1.data?.items?.[0]?.id]))
const badKind = await http('GET', '/api/sync/flags?kind=bogus', { jar: sessions.alice })
check(badKind.status === 400 && badKind.data?.v === 1 && badKind.data.error === 'invalid_choice' && badKind.data.param === 'kind', 'an unknown flag kind is a 400 in the shaped error', JSON.stringify(badKind.data))
check((await http('GET', '/api/sync/flags', { jar: adminJar })).status === 200, 'read side: the administrator reads the flags')
check((await http('GET', '/api/sync/items')).status === 401 && (await http('GET', '/api/sync/flags')).status === 401, 'read side: without a session both routes answer 401')
check((await http('GET', '/api/sync/items', { headers: bearer(devA.token) })).status === 401, 'read side: the application token does not open the browser routes (401)')
const page = await http('GET', `/api/sync/items?device=${devA.deviceId}&stream=incidents&after=10&limit=5`, { jar: sessions.alice })
check(page.data?.items?.map((i) => i.number).join() === '11,12,13,14,15' && page.data.next_after === 15, 'read side: after and limit page through a stream in order')

// ---- rate limit, on a device of its own ----
const devR = await enrol('sync-rate', alice)
let limited = null
for (let i = 0; i < 260 && !limited; i++) {
  const res = await state(devR.token)
  if (res.status === 429) limited = res
}
check(limited?.data?.error === 'rate_limited' && Number(limited.headers.get('retry-after')) >= 1, 'rate limit: a device that sends more than 240 requests a minute gets 429 with Retry-After', limited ? limited.text : 'never limited')
check((await state(devA.token)).status === 200, 'rate limit: another device is not affected')

// ---- revocation takes effect at once ----
const devX = await enrol('sync-rolf-laptop', rolf)
check((await post(devX.token, 'incidents', [item(1, { incident_id: 'inc-x1' })])).status === 200, 'before revocation the device uploads')
const revoke = await http('POST', `/api/admin/devices/${devX.deviceId}/revoke`, { jar: adminJar, ip: '10.0.0.1', json: {} })
const afterRevoke = await post(devX.token, 'incidents', [item(2, { incident_id: 'inc-x2' })])
check(revoke.status === 200 && afterRevoke.status === 401 && afterRevoke.data?.error === 'device_revoked', 'a revoked device is refused at once with 401 device_revoked, while its token is still unexpired', `${afterRevoke.status} ${afterRevoke.text}`)
check((await state(devX.token)).data?.error === 'device_revoked', 'a revoked device is refused on the state route too')
const keptRows = await http('GET', `/api/sync/items?device=${devX.deviceId}&stream=incidents`, { jar: adminJar })
check(keptRows.data?.items?.length === 1, 'what a revoked device uploaded before stays on the server')

const devC = await enrol('sync-carol-laptop', carol)
check((await state(devC.token)).status === 200, 'before the ban the user can use the API')
const ban = await http('POST', `/api/admin/users/${carol.id}/ban`, { jar: adminJar, ip: '10.0.0.1', json: { reason: 'test' } })
const banned = await state(devC.token)
check(ban.status === 200 && banned.status === 401 && banned.data?.error === 'user_disabled', 'a disabled user is refused at once with 401 user_disabled', `${banned.status} ${banned.text}`)

// A new login of another user on the same device takes the device over: the first user's token no longer fits it.
const devS = await enrol('sync-shared-laptop', rita)
const ritaToken = devS.token
check((await state(ritaToken)).status === 200, 'before the device changes hands the first user uses it')
// The device's owner is the user of the token request itself (the `sub` of its access token), so logins that follow each
// other within the same second (the resolution of a refresh token's creation time) must still hand the device over.
const second = await login({ deviceId: devS.deviceId, email: opie.email, secret: opie.secret }).catch((error) => ({ error }))
if (second.error) {
  check(false, 'another user can log in on an existing device', String(second.error))
} else {
  const mismatch = await state(ritaToken)
  check(mismatch.status === 401 && mismatch.data?.error === 'unknown_device', "a token whose device now belongs to another user is refused (401 unknown_device)", `${mismatch.status} ${mismatch.text}`)
  check((await state(second.access_token)).status === 200, "the device's new user is accepted")
  // Several logins of alternating users on one device without any pause: the owner is always the user of the last one.
  const ownerOf = async () => (await http('GET', '/api/admin/devices?limit=200', { jar: adminJar, ip: '10.0.0.1' })).data?.items?.find((d) => d.id === devS.deviceId)?.userId
  let lastUser = opie
  let ownerOk = (await ownerOf()) === opie.id
  for (const user of [rita, opie, rita, opie, rita]) {
    await login({ deviceId: devS.deviceId, email: user.email, secret: user.secret })
    lastUser = user
    ownerOk = ownerOk && (await ownerOf()) === user.id
  }
  check(ownerOk && lastUser === rita, 'five back-to-back logins of two users on one device: after each, the device belongs to the user who just logged in', `owner ${await ownerOf()}`)
}

process.exit(fails > 0 ? 1 : 0)
