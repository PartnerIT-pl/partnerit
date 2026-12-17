// End-to-end scenarios of the manager API (GET /api/manager/...) and the read models behind it, against a running
// production build (started by tests/e2e.sh). Devices of two operators upload items of all four streams in the shapes the
// application sends (crates/feed, crates/audit, crates/secrets, crates/kb); the manager, the operators and the refused
// callers then read them back. One PASS/FAIL line per assertion. Every name, host and value is visibly fake, and the
// secret-shaped strings are assembled at run time and appear only in uploads that the intake must refuse.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, sealAudit } from './lib/fake.mjs'
import { Jar, makeClient } from './lib/client.mjs'

const B = process.env.E2E_BASE_URL
const PG = process.env.E2E_PG_CONTAINER
const ADMIN_SECRET = readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim()
let fails = 0
const check = (ok, message, detail = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${String(detail).slice(0, 300)})` : ''}`); if (!ok) fails++ }
const sha = (value) => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex')
const { http, signIn, createUser, registerDevice, login, freshIp } = makeClient(B)
const psql = (query) => execFileSync('docker', ['exec', PG, 'psql', '-U', 'postgres', '-d', 'partnerit_test', '-Atc', query]).toString().trim()

// Secret-shaped text, assembled here and never written in full in a file: the intake must refuse every upload that holds it.
const BEARER = `Bearer ${'Ab1x'.repeat(7)}`
const TOKEN_VALUE = `${'tk'.repeat(8)}-fake-value`
const SECRETS = [BEARER, BEARER.slice(7), TOKEN_VALUE]
const answers = [] // the text of every answer of the manager API, scanned at the end

// ---- accounts ----
const adminJar = await signIn(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_SECRET)
const mgr = await createUser(adminJar, 'mgr-views@example.invalid', ['manager'])
const opA = await createUser(adminJar, 'op-a-views@example.invalid', ['operator'])
const opB = await createUser(adminJar, 'op-b-views@example.invalid', ['operator'])
const norole = await createUser(adminJar, 'norole-views@example.invalid', ['operator'])
psql(`update "user" set role = 'none' where id = '${norole.id}'`)
// A manager who never enrolled the second factor: signed in with a password only.
const noTotpCreated = await http('POST', '/api/admin/users', { jar: adminJar, ip: '10.0.0.1', json: { email: 'nototp-views@example.invalid', name: 'nototp', roles: ['manager'] } })
const noTotpJar = new Jar()
{
  const ip = freshIp()
  const token = new URL(noTotpCreated.data.invitation.url).searchParams.get('token')
  await http('POST', '/api/auth/reset-password', { jar: noTotpJar, ip, json: { token, newPassword: USER_PASSWORD } })
  await http('POST', '/api/auth/sign-in/email', { jar: noTotpJar, ip, json: { email: 'nototp-views@example.invalid', password: USER_PASSWORD } })
}
const jars = {
  mgr: await signIn(mgr.email, USER_PASSWORD, mgr.secret),
  admin: adminJar,
  a: await signIn(opA.email, USER_PASSWORD, opA.secret),
  b: await signIn(opB.email, USER_PASSWORD, opB.secret),
  norole: await signIn(norole.email, USER_PASSWORD, norole.secret),
  nototp: noTotpJar,
}
const get = async (who, path) => {
  const res = await http('GET', path, { jar: who === null ? undefined : jars[who] })
  answers.push(res.text)
  return res
}
const enrol = async (name, user) => {
  const deviceId = await registerDevice(name)
  return { deviceId, name, token: (await login({ deviceId, email: user.email, secret: user.secret })).access_token, next: { audit: 1, beads: 1, incidents: 1, kb: 1 } }
}
const devA = await enrol('views-laptop-a', opA)
const devB = await enrol('views-laptop-b', opB)

/** Uploads payloads as consecutive items of a stream; returns the intake's answer. */
async function send(dev, stream, payloads) {
  const items = payloads.map((payload, i) => ({ number: dev.next[stream] + i, sha256: sha(payload), payload }))
  const res = await http('POST', '/api/sync/batch', { headers: { authorization: `Bearer ${dev.token}` }, json: { v: 1, stream, items } })
  if (res.status === 200) dev.next[stream] += payloads.length
  return { res, items }
}
const stored = (up) => up.res.status === 200 && up.res.data.results.every((r) => r.status === 'stored')

// ---- the data ----
const S1 = '11111111-1111-4111-8111-111111111111'
const S2 = '22222222-2222-4222-8222-222222222222'
const NIL = '00000000-0000-0000-0000-000000000000'
const H1 = 'aaaaaaaa-0000-4000-8000-000000000001'
const H2 = 'aaaaaaaa-0000-4000-8000-000000000002'
const H3 = 'aaaaaaaa-0000-4000-8000-000000000003'

// incidents (crates/feed/src/incidents.rs)
const incident = (id, o) => ({
  v: 1, kind: 'incident', incident_id: id, id, who: { user: o.user, conversation: o.conversation }, where: { system: o.system, host: o.host, session: o.session },
  detected_at: o.at, route: o.route, rule: o.rule, secret_type: 'password', marker: '[REDACTED:password:1]',
  location: { origin: { kind: 'tool_call', tool: 'tmux_run', call_id: `call-${id}` }, field: 'output', line: 1, offset: 4 },
  reached: { model: o.model ?? 'unknown', host: 'no', disk: 'unknown' }, state: { state: 'open' }, correlation: 'fake-correlation-key', occurrences: o.occurrences ?? 1,
})
const decision = (id, state, by, at) => ({ v: 1, kind: 'incident_state', incident_id: id, state: { state, by, at } })
const incidentsA = [
  incident('inc-a1', { user: 'user-a', conversation: 'conv-a1', system: 'sys-1', host: 'host-1', session: 'sess-1', at: '2026-12-01T09:00:00.000Z', route: 'tool_result', rule: 'text.secret.password', model: 'yes', occurrences: 4 }),
  incident('inc-a2', { user: 'user-a', conversation: 'conv-a1', system: 'sys-2', host: 'host-2', session: 'sess-2', at: '2026-12-02T09:00:00.000Z', route: 'command', rule: 'posix.secret.token' }),
  decision('inc-a1', 'confirmed', 'user-a', '2026-12-01T09:30:00.000Z'),
  { v: 1, kind: 'incident', incident_id: 'inc-a-refused', id: 'inc-a-refused', access_token: TOKEN_VALUE },
  decision('inc-a2', 'dismissed', 'user-a', '2026-12-02T09:30:00.000Z'),
]
const incidentsB = [incident('inc-b1', { user: 'user-b', conversation: 'conv-b1', system: 'sys-1', host: 'host-3', session: 'sess-3', at: '2026-12-03T09:00:00.000Z', route: 'user_prompt', rule: 'text.secret.password' })]

// audit (crates/audit): a hash chain per device; device A has one record whose `prev` is wrong (number 4)
const genesis = (device) => sha(`partnerit-audit-genesis-v1:${device}`)
function auditChain(dev, specs, { breakAt = null } = {}) {
  let prev = genesis(dev.deviceId)
  return specs.map((spec, i) => {
    const seq = i + 1
    const record = sealAudit({
      v: 1, seq, prev: seq === breakAt ? sha('some other record') : prev, ts: spec.ts, device: dev.deviceId, user: spec.user, conversation: spec.conversation ?? null,
      system: spec.system ?? null, host: spec.host ?? null, session: spec.session ?? null, kind: spec.kind, data: spec.data ?? {},
    })
    prev = record.hash
    return record
  })
}
const call = (status, tool = 'tmux_run') => ({ tool, call_id: 'c1', outcome: { status }, duration_ms: 12, output_bytes: 100 })
const auditA = auditChain(devA, [
  { ts: '2026-12-01T08:00:00.000Z', user: 'user-a', kind: 'login' },
  { ts: '2026-12-01T08:01:00.000Z', user: 'user-a', conversation: 'conv-a1', system: 'sys-1', host: 'host-1', session: 'sess-1', kind: 'tool_call_started', data: { tool: 'tmux_run', call_id: 'c1', arguments_summary: 'df -h' } },
  { ts: '2026-12-01T08:02:00.000Z', user: 'user-a', conversation: 'conv-a1', system: 'sys-1', host: 'host-1', session: 'sess-1', kind: 'tool_call_finished', data: call('ok') },
  { ts: '2026-12-01T08:03:00.000Z', user: 'user-a', conversation: 'conv-a1', system: 'sys-2', host: 'host-2', session: 'sess-2', kind: 'tool_call_finished', data: call('refused', 'tmux_ssh_connect') },
  { ts: '2026-12-01T08:04:00.000Z', user: 'user-a', conversation: 'conv-a2', system: 'sys-1', host: 'host-1', session: 'sess-1', kind: 'approval_approved', data: { approval_id: 'ap-1' } },
  { ts: '2026-12-01T08:05:00.000Z', user: 'user-a', conversation: 'conv-a2', system: 'sys-1', host: 'host-1', session: 'sess-1', kind: 'tool_call_finished', data: call('error') },
  { ts: '2026-12-01T08:06:00.000Z', user: 'user-a', conversation: 'conv-a2', system: 'sys-1', host: 'host-1', session: 'sess-1', kind: 'tool_call_started', data: { tool: 'tmux_run', call_id: 'c9', arguments_summary: `curl -H "Authorization: ${BEARER}" https://svc.example.test` } },
], { breakAt: 4 })
const auditB = auditChain(devB, [
  { ts: '2026-12-02T08:00:00.000Z', user: 'user-b', kind: 'login' },
  { ts: '2026-12-02T08:01:00.000Z', user: 'user-b', conversation: 'conv-b1', system: 'sys-3', host: 'host-3', session: 'sess-3', kind: 'tool_call_finished', data: call('ok', 'rdp_connect') },
  { ts: '2026-12-02T08:02:00.000Z', user: 'user-b', kind: 'logout', data: { context: { core: { instance: 'core-1', host: 'jump01.example.invalid', account: 'ops' } } } },
])

// beads (crates/feed/src/beads.rs)
const DB1 = `system:${S1}`
const header = (database, kind, seq, extra = {}) => ({ v: 1, kind, database_id: database, scope: database.startsWith('system:') ? 'system' : database === 'general' ? 'general' : 'area', scope_id: database === 'general' ? null : database.split(':')[1], prefix: 'fk', project_id: `proj-${database}`, seq, ...extra })
const beadsEvent = (database, seq, op, issueId, issue, extra = {}) => ({ ...header(database, 'event', seq), ts: `2026-12-01T10:0${seq}:00Z`, op, issue_id: issueId, actor: 'user-a', record: { seq, op, issue_id: issueId, issue }, ...extra })
const issueLine = (id, o) => ({ id, title: o.title, status: o.status ?? 'open', priority: o.priority ?? 2, issue_type: o.type ?? 'task', assignee: o.assignee ?? null, labels: o.labels ?? [], created_by: 'user-a', created_at: '2026-12-01T10:00:00Z', updated_at: o.updated ?? '2026-12-01T10:00:00Z', closed_at: o.closed ?? null })
const beadsA = [
  beadsEvent(DB1, 1, 'create', 'fk-1', issueLine('fk-1', { title: 'Fix backup job', priority: 1, labels: ['backup', 'ops'] })),
  beadsEvent(DB1, 2, 'create', 'fk-2', issueLine('fk-2', { title: 'Rotate certificates', priority: 2 })),
  beadsEvent(DB1, 3, 'update', 'fk-1', issueLine('fk-1', { title: 'Fix backup job', status: 'in_progress', priority: 1, assignee: 'ann', labels: ['backup', 'ops'], updated: '2026-12-01T10:03:00Z' })),
  beadsEvent(DB1, 4, 'close', 'fk-2', issueLine('fk-2', { title: 'Rotate certificates', status: 'closed', closed: '2026-12-01T10:04:00Z', updated: '2026-12-01T10:04:00Z' })),
  // an export that was interrupted (no end): ignored by the server's copy
  { ...header(DB1, 'snapshot', 4, { export_id: 'exp-5', part: 1, issues: [issueLine('fk-ghost', { title: 'Ghost of an interrupted export' })] }) },
  // continuity lost: a full export of two parts, and its end
  { ...header(DB1, 'snapshot', 2, { export_id: 'exp-6', part: 1, issues: [issueLine('fk-1', { title: 'Fix backup job (after restore)', priority: 1, labels: ['backup'] }), { id: 'fk-9', withheld: { reason: 'oversized', bytes: 999999 } }] }) },
  { ...header(DB1, 'snapshot_part', 2, { export_id: 'exp-6', part: 2, issues: [issueLine('fk-3', { title: 'Renew the VPN licence', priority: 3, assignee: 'bob', labels: ['vpn'] })] }) },
  { ...header(DB1, 'snapshot_end', 2, { export_id: 'exp-6', parts: 2, issue_count: 3, resume: { seq: 2, ts: '2026-12-01T10:02:00Z', issue_id: 'fk-2', project_id: `proj-${DB1}` } }) },
  // the journal goes on from the export: an event the export already covers (ignored), a new one, one the intake refuses, one more
  beadsEvent(DB1, 2, 'update', 'fk-3', issueLine('fk-3', { title: 'Stale title' })),
  beadsEvent(DB1, 3, 'update', 'fk-3', issueLine('fk-3', { title: 'Renew the VPN licence', status: 'closed', priority: 3, assignee: 'bob', labels: ['vpn'], closed: '2026-12-01T11:00:00Z', updated: '2026-12-01T11:00:00Z' })),
  beadsEvent(DB1, 4, 'update', 'fk-3', issueLine('fk-3', { title: `Leaked ${BEARER}` })),
  beadsEvent(DB1, 5, 'create', 'fk-4', issueLine('fk-4', { title: 'Prune old snapshots', priority: 4, type: 'chore' })),
  beadsEvent('general', 1, 'create', 'gn-1', issueLine('gn-1', { title: 'Plan the maintenance window', priority: 2 }), { prefix: 'gn' }),
  beadsEvent('area:ops', 1, 'create', 'ar-1', issueLine('ar-1', { title: 'Tidy the runbooks', priority: 3 }), { prefix: 'ar' }),
  beadsEvent(DB1, 6, 'delete', 'fk-4', undefined),
]
const beadsB = [beadsEvent(DB1, 1, 'create', 'fk-1', issueLine('fk-1', { title: 'Fix backup job (copy on station B)', priority: 1 }))]

// knowledge base (crates/kb/src/changes.rs)
const fact = (id, host, key, value, at, extra = {}) => ({ id, host_id: host, key, value, collector: 'linux.identity', command: `read ${key}`, collected_at: at, confidence: 'read', ...extra })
const change = (seq, system, kind, body, at = `2026-12-01T12:0${seq}:00Z`) => ({ seq, at, system_id: system, kind, ...body })
const F = (n) => `ffffffff-0000-4000-8000-00000000000${n}`
const kbA = [
  change(1, NIL, 'fact_added', { fact_id: F(5), host_id: H2, fact: fact(F(5), H2, 'net.hostname', 'srv2.example.test', '2026-12-01T12:01:00Z') }),
  change(2, S1, 'fact_added', { fact_id: F(1), host_id: H1, fact: fact(F(1), H1, 'os.release.version_id', '12', '2026-12-01T12:02:00Z') }),
  change(3, S1, 'fact_added', { fact_id: F(2), host_id: H1, fact: fact(F(2), H1, 'net.hostname', 'srv1.example.test', '2026-12-01T12:03:00Z') }),
  change(4, S1, 'fact_superseded', { fact_id: F(3), host_id: H1, supersedes: F(1), fact: fact(F(3), H1, 'os.release.version_id', '13', '2026-12-01T12:04:00Z', { supersedes: F(1) }) }),
  change(5, S1, 'fact_gone', { fact_id: F(2), host_id: H1, key: 'net.hostname', collector: 'linux.identity', gone_at: '2026-12-01T12:05:00Z' }),
  change(6, S1, 'host_placed', { document_id: `host:${H2}`, host_id: H2, from_system_id: NIL }, '2026-12-01T12:06:00Z'),
  change(7, S1, 'note_added', { document_id: `system:${S1}`, note_id: 'note-1', note: { id: 'note-1', document_id: `system:${S1}`, kind: 'observation', text: 'Backups run at night', basis: 'crontab', author: 'user-a', created_at: '2026-12-01T12:07:00Z', refs: ['os.release.version_id'] } }, '2026-12-01T12:07:00Z'),
  change(8, S1, 'document_regenerated', { document_id: `system:${S1}`, sha256: 'a'.repeat(64), bytes: 1200 }, '2026-12-01T12:08:00Z'),
  change(9, S1, 'document_regenerated', { document_id: `system:${S1}`, sha256: 'b'.repeat(64), bytes: 1500 }, '2026-12-01T12:09:00Z'),
  change(10, S1, 'note_added', { document_id: `system:${S1}`, note_id: 'note-2', note: { id: 'note-2', document_id: `system:${S1}`, kind: 'conclusion', text: `Token is ${BEARER}`, basis: 'x', author: 'user-a', created_at: '2026-12-01T12:10:00Z' } }, '2026-12-01T12:10:00Z'),
  change(11, S1, 'fact_added', { fact_id: F(6), host_id: H2, fact: fact(F(6), H2, 'os.release.version_id', '11', '2026-12-01T12:11:00Z') }, '2026-12-01T12:11:00Z'),
]
// Agents' facts (kb_fact of the application): one that differs from the collected value of the same key, one of a key only the agent has.
const agentFact = (id, host, key, value, at) => ({ id, host_id: host, subject: 'service', key, value, basis: 'systemctl status nginx', protocol: 'ssh', session: 'ai-web03', author: 'claude:conv-b', recorded_at: at })
const kbB = [
  change(1, S2, 'fact_added', { fact_id: F(7), host_id: H3, fact: fact(F(7), H3, 'net.hostname', 'srv3.example.test', '2026-12-02T12:01:00Z') }, '2026-12-02T12:01:00Z'),
  change(2, S2, 'agent_fact_added', { fact_id: F(8), host_id: H3, fact: agentFact(F(8), H3, 'net.hostname', 'srv3-alias.example.test', '2026-12-02T12:02:00Z') }, '2026-12-02T12:02:00Z'),
  change(3, S2, 'agent_fact_added', { fact_id: F(9), host_id: H3, fact: agentFact(F(9), H3, 'svc[nginx].role', 'reverse proxy', '2026-12-02T12:03:00Z') }, '2026-12-02T12:03:00Z'),
]

// ---- upload ----
const ups = {
  incA: await send(devA, 'incidents', incidentsA), incB: await send(devB, 'incidents', incidentsB),
  audA: await send(devA, 'audit', auditA), audB: await send(devB, 'audit', auditB),
  beaA: await send(devA, 'beads', beadsA), beaB: await send(devB, 'beads', beadsB),
  kbA: await send(devA, 'kb', kbA), kbB: await send(devB, 'kb', kbB),
}
const refusedOf = (up) => up.res.data?.results?.filter((r) => r.status === 'rejected').map((r) => `${r.number}:${r.rule}`).join()
check(stored(ups.incB) && ups.incA.res.data?.results?.filter((r) => r.status === 'stored').length === 4 && refusedOf(ups.incA) === '4:token_field', 'the incident stream is stored: four items, and the one with a token field refused', JSON.stringify(ups.incA.res.data))
check(ups.audA.res.data?.chain_breaks?.join() === '4' && refusedOf(ups.audA) === '7:bearer_value' && stored(ups.audB) && ups.audB.res.data.chain_breaks.length === 0, 'the audit streams are stored: device A has one chain break (4) and one refused record (7), device B none', JSON.stringify(ups.audA.res.data))
check(refusedOf(ups.beaA) === '11:bearer_value' && stored(ups.beaB) && ups.beaA.res.data.results.length === beadsA.length, 'the Beads streams are stored: the event with a bearer value (11) is refused', JSON.stringify(ups.beaA.res.data?.results?.filter((r) => r.status !== 'stored')))
check(refusedOf(ups.kbA) === '10:bearer_value' && stored(ups.kbB), 'the knowledge-base streams are stored: the note with a bearer value (10) is refused')

const j = (res) => res.data
const ids = (res, key) => (res.data?.items ?? []).map((r) => r[key])
const authorise = async (who, path) => (await get(who, path)).status

// ---- access ----
const routes = [
  '/api/manager/incidents', '/api/manager/incidents/summary', `/api/manager/incidents/${devA.deviceId}/inc-a1`, '/api/manager/audit', '/api/manager/audit/chains',
  `/api/manager/audit/${devA.deviceId}/1`, '/api/manager/issues', `/api/manager/issues/${devA.deviceId}/${encodeURIComponent(DB1)}/fk-1`, '/api/manager/knowledge/systems',
  `/api/manager/knowledge/systems/${S1}`, `/api/manager/knowledge/systems/${S1}/facts`, `/api/manager/knowledge/documents/${encodeURIComponent(`system:${S1}`)}`,
  `/api/manager/knowledge/documents/${encodeURIComponent(`system:${S1}`)}/versions/1`, '/api/manager/settings/ticket-lifetime',
]
const statuses = async (who) => Promise.all(routes.map((r) => authorise(who, r)))
check((await statuses(null)).every((s) => s === 401), 'without a session every manager route answers 401')
check((await statuses('norole')).every((s) => s === 403), 'a user without a role is refused (403) on every manager route', (await statuses('norole')).join())
check((await statuses('nototp')).every((s) => s === 403), 'a manager without the second factor is refused (403) on every manager route', (await statuses('nototp')).join())
const mgrStatuses = await statuses('mgr')
check(mgrStatuses.every((s) => s === 200), 'the manager can call every route (200)', mgrStatuses.join())
check((await statuses('admin')).every((s) => s === 200), 'the administrator can call every route (200)')
const opStatuses = await statuses('a')
check(opStatuses.slice(0, -1).every((s) => s === 200) && opStatuses.at(-1) === 403, 'an operator can call every list and detail route, but not the ticket-lifetime setting (403)', opStatuses.join())
const postRefused = await http('POST', '/api/manager/incidents', { jar: jars.mgr, json: {} })
check(postRefused.status === 405 && postRefused.headers.get('allow') === 'GET, HEAD' && postRefused.headers.get('content-type')?.includes('application/json') && postRefused.data?.error === 'method_not_allowed' && postRefused.data.v === 1, 'a POST to a read-only manager route is a JSON 405 with Allow, not the page renderer\'s HTML', `${postRefused.status} ${postRefused.text.slice(0, 120)}`)
const unknownRoute = await http('GET', '/api/manager/no-such-thing', { jar: jars.mgr })
check(unknownRoute.status === 404 && unknownRoute.data?.v === 1 && unknownRoute.data.error === 'not_found' && typeof unknownRoute.data.message === 'string', 'an unknown path under /api/manager is a JSON 404 in the error shape', `${unknownRoute.status} ${unknownRoute.text.slice(0, 120)}`)
{
  // One error shape for the whole API: {v: 1, error: <code>, message}, the status set (the pages read `message`, the application `error`).
  // A refusal that names a parameter has `param` (and `details` for numbers or a list); any other has only v, error and message.
  const shape = (res, status, code, param) => res.status === status && res.data?.v === 1 && res.data.error === code && typeof res.data.message === 'string' && res.data.message.length > 0 && res.data.param === param && Object.keys(res.data).every((key) => ['v', 'error', 'message', 'param', 'details'].includes(key)) && (param !== undefined || Object.keys(res.data).sort().join() === 'error,message,v')
  const bad = await get('mgr', '/api/manager/incidents?limit=0')
  const missing = await get('mgr', `/api/manager/incidents/${devA.deviceId}/nothing`)
  const anon = await get(null, '/api/manager/incidents')
  const nobody = await get('norole', '/api/manager/incidents')
  const lifetime = await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.mgr, json: { seconds: 1 } })
  check(shape(bad, 400, 'out_of_range', 'limit') && bad.data.details?.min === 1 && bad.data.details.max === 200 && shape(missing, 404, 'not_found') && shape(anon, 401, 'unauthorized') && shape(nobody, 403, 'forbidden') && shape(lifetime, 400, 'out_of_range', 'seconds'),
    'the manager API answers 400, 404, 401, 403 (also from the shared settings handler) in one shape {v, error, message}', [bad, missing, anon, nobody, lifetime].map((r) => r.text.slice(0, 90)).join(' | '))
}

// ---- incidents ----
const incAll = await get('mgr', '/api/manager/incidents')
check(incAll.data?.v === 1 && incAll.data.total === 4 && incAll.data.items.length === 4 && incAll.data.page === 1 && incAll.data.limit === 50, 'the manager lists the four incidents of both devices, v 1', incAll.text.slice(0, 200))
const byId = Object.fromEntries((incAll.data?.items ?? []).map((r) => [r.incident_id, r]))
check(byId['inc-a1']?.state === 'confirmed' && byId['inc-a1'].decided_by === 'user-a' && byId['inc-a1'].decided_at === '2026-12-01T09:30:00.000Z' && byId['inc-a2']?.state === 'dismissed' && byId['inc-b1']?.state === 'open',
  'each incident shows its latest state, who decided and when')
check(byId['inc-a1']?.rule === 'text.secret.password' && byId['inc-a1'].route === 'tool_result' && byId['inc-a1'].user === 'user-a' && byId['inc-a1'].conversation === 'conv-a1' && byId['inc-a1'].system === 'sys-1' && byId['inc-a1'].host === 'host-1' &&
  byId['inc-a1'].session === 'sess-1' && byId['inc-a1'].reached.model === 'yes' && byId['inc-a1'].reached.host === 'no' && byId['inc-a1'].occurrences === 4 && byId['inc-a1'].origin.tool === 'tmux_run' && byId['inc-a1'].device?.name === 'views-laptop-a' && byId['inc-a1'].uploaded_by?.id === opA.id,
  'an incident carries rule, route, user, conversation, system, host, session, what it reached, the device and the uploader', JSON.stringify(byId['inc-a1']))
check(byId['inc-a-refused']?.state === 'rejected' && byId['inc-a-refused'].rejected_rule === 'token_field' && byId['inc-a-refused'].rule === null && byId['inc-a-refused'].detected_at === null, 'an incident the intake refused shows as rejected with the rule and nothing else')
// `has_excerpt` is a yes or no; the excerpt itself belongs to the detail.
const incKeys = JSON.stringify(Object.keys(byId['inc-a1'] ?? {}).filter((k) => k !== 'has_excerpt'))
check(!/marker|correlation|secret_value|excerpt|content/.test(incKeys), 'an incident row has no field for the marker, the correlation key or any content', incKeys)
check(JSON.stringify(ids(await get('mgr', '/api/manager/incidents?state=open'), 'incident_id')) === '["inc-b1"]' &&
  JSON.stringify(ids(await get('mgr', '/api/manager/incidents?state=rejected'), 'incident_id')) === '["inc-a-refused"]' &&
  JSON.stringify(ids(await get('mgr', '/api/manager/incidents?state=confirmed'), 'incident_id')) === '["inc-a1"]', 'filter by state: open, rejected, confirmed')
const filtered = async (q) => ids(await get('mgr', `/api/manager/incidents?${q}&sort=detected_at&order=asc`), 'incident_id').join()
check((await filtered('rule=text.secret.password')) === 'inc-a1,inc-b1' && (await filtered('route=command')) === 'inc-a2' && (await filtered('user=user-b')) === 'inc-b1' &&
  (await filtered(`device=${devA.deviceId}&system=sys-1`)) === 'inc-a1' && (await filtered('conversation=conv-a1')) === 'inc-a1,inc-a2' && (await filtered('host=host-3')) === 'inc-b1' &&
  (await filtered('reached_model=yes')) === 'inc-a1' && (await filtered('reached_model=unknown')) === 'inc-a2,inc-b1', 'filters by rule, route, user, device with system, conversation, host and reach')
check((await filtered('from=2026-12-02&to=2026-12-02T23:59:59Z')) === 'inc-a2' && (await filtered('from=2026-12-02')) === 'inc-a2,inc-b1', 'filter by the time of detection (an incident without a time is outside any period)')
const sorted = (q) => get('mgr', `/api/manager/incidents?${q}`).then((r) => ids(r, 'incident_id').join())
check((await sorted('sort=detected_at&order=desc&state=confirmed')) === 'inc-a1' && (await sorted('sort=route&order=asc')).startsWith('inc-a2') && (await sorted('sort=user&order=desc')) .startsWith('inc-b1'), 'sort by time, route and user, both ways')
const sortRule = ids(await get('mgr', '/api/manager/incidents?sort=rule&order=asc'), 'incident_id')
check(sortRule[0] === 'inc-a2' && sortRule.at(-1) === 'inc-a-refused', 'a row without the sorted value comes last', sortRule.join())
const pg1 = await get('mgr', '/api/manager/incidents?limit=3&sort=detected_at&order=asc')
const pg2 = await get('mgr', '/api/manager/incidents?limit=3&page=2&sort=detected_at&order=asc')
check(pg1.data.items.length === 3 && pg2.data.items.length === 1 && pg1.data.total === 4 && pg2.data.page === 2 && new Set([...ids(pg1, 'incident_id'), ...ids(pg2, 'incident_id')]).size === 4, 'paging: pages of three and one, the total is 4, no row twice')
for (const [q, what, code, param] of [['limit=500', 'a page size above the bound', 'out_of_range', 'limit'], ['limit=0', 'page size 0', 'out_of_range', 'limit'], ['page=x', 'a page that is not a number', 'out_of_range', 'page'], ['sort=nonsense', 'an unknown sort', 'invalid_choice', 'sort'], ['order=up', 'an unknown order', 'invalid_choice', 'order'], ['state=bogus', 'an unknown state', 'invalid_choice', 'state'],
  ['from=yesterday', 'a time that is not ISO 8601', 'invalid_date', 'from'], ['from=2026-12-05&to=2026-12-01', 'a period that ends before it starts', 'from_after_to', undefined], ['stat=open', 'an unknown parameter', 'unknown_parameter', 'stat'], ['rule=a&rule=b', 'a repeated parameter', 'given_once', 'rule'], ['reached_model=maybe', 'an unknown reach value', 'invalid_choice', 'reached_model'], [`rule=${'x'.repeat(201)}`, 'a value that is too long', 'too_long', 'rule']]) {
  const r = await get('mgr', `/api/manager/incidents?${q}`)
  check(r.status === 400 && typeof r.data?.message === 'string' && r.data.message.length < 100 && !/[<>]/.test(r.data.message), `${what} is refused with 400 and a short message`, `${r.status} ${r.text.slice(0, 120)}`)
  check(r.data?.error === code && r.data.param === param, `${what} has the code ${code}${param ? ` and the parameter name ${param}` : ''}`, r.text.slice(0, 160))
}
const detail = await get('mgr', `/api/manager/incidents/${devA.deviceId}/inc-a1`)
check(detail.data?.v === 1 && detail.data.incident.state === 'confirmed' && detail.data.history.map((h) => `${h.number}:${h.kind}:${h.state}`).join() === '1:incident:open,3:incident_state:confirmed' && detail.data.history[1].by === 'user-a',
  'one incident with the history of its states, in the order the device made them', JSON.stringify(detail.data?.history))
const detailRefused = await get('mgr', `/api/manager/incidents/${devA.deviceId}/inc-a-refused`)
check(detailRefused.data?.incident.state === 'rejected' && detailRefused.data.history.length === 1 && detailRefused.data.history[0].rejected_rule === 'token_field', 'the history of a refused incident item is its refusal', detailRefused.text.slice(0, 200))
check((await get('mgr', `/api/manager/incidents/${devA.deviceId}/nothing`)).status === 404 && (await get('mgr', '/api/manager/incidents/no-such-device/inc-a1')).status === 404, 'an unknown incident is 404')
const summary = await get('mgr', '/api/manager/incidents/summary')
const keyed = (list) => Object.fromEntries((list ?? []).map((e) => [e.key, e.count]))
check(summary.data?.v === 1 && summary.data.total === 4 && summary.data.occurrences === 7 && JSON.stringify(keyed(summary.data.by_state)) === JSON.stringify({ confirmed: 1, dismissed: 1, open: 1, rejected: 1 }) &&
  keyed(summary.data.by_rule)['text.secret.password'] === 2 && keyed(summary.data.by_route).tool_result === 1 && keyed(summary.data.by_user)['user-a'] === 2 && keyed(summary.data.by_system)['sys-1'] === 2,
  'the summary counts by state, rule, route, user and system', summary.text.slice(0, 400))
const period = await get('mgr', '/api/manager/incidents/summary?from=2026-12-02&to=2026-12-03T23:59:59Z')
check(period.data?.total === 2 && keyed(period.data.by_state).dismissed === 1 && keyed(period.data.by_state).open === 1 && period.data.from === '2026-12-02T00:00:00.000Z', 'the summary of a period counts only the incidents detected in it')
check((await get('mgr', '/api/manager/incidents/summary?from=nope')).status === 400, 'the summary refuses a bad period (400)')
const opA_inc = await get('a', '/api/manager/incidents')
const opB_inc = await get('b', '/api/manager/incidents')
check(ids(opA_inc, 'incident_id').sort().join() === 'inc-a-refused,inc-a1,inc-a2' && opA_inc.data.total === 3 && ids(opB_inc, 'incident_id').join() === 'inc-b1', 'an operator sees only the incidents their device uploaded')
check((await get('b', `/api/manager/incidents/${devA.deviceId}/inc-a1`)).status === 404 && (await get('a', `/api/manager/incidents/${devA.deviceId}/inc-a1`)).status === 200, 'an operator gets 404 for another operator\'s incident and 200 for their own')
check((await get('b', '/api/manager/incidents/summary')).data?.total === 1 && (await get('a', '/api/manager/incidents?device=' + devB.deviceId)).data?.total === 0, 'an operator\'s summary and device filter stay inside their own uploads')

// ---- audit ----
const audAll = await get('mgr', '/api/manager/audit?limit=200')
check(audAll.data?.total === 10 && audAll.data.v === 1, 'the manager lists the ten audit records of both devices', audAll.text.slice(0, 200))
const aud = async (q) => (await get('mgr', `/api/manager/audit?${q}&sort=ts&order=asc&limit=200`)).data
const keyOf = (data) => (data?.items ?? []).map((r) => `${r.device.name.slice(-1)}${r.number}`).join()
check(keyOf(await aud('kind=tool_call_finished')) === 'a3,a4,a6,b2' && keyOf(await aud('user=user-b')) === 'b1,b2,b3' && keyOf(await aud(`device=${devA.deviceId}&conversation=conv-a2`)) === 'a5,a6' &&
  keyOf(await aud('system=sys-2')) === 'a4' && keyOf(await aud('host=host-3')) === 'b2' && keyOf(await aud('session=sess-1')) === 'a2,a3,a5,a6', 'audit filters: kind, user, device with conversation, system, host, session')
check(keyOf(await aud('outcome=refused')) === 'a4' && keyOf(await aud('outcome=ok')) === 'a3,b2' && keyOf(await aud('outcome=approved')) === 'a5' && keyOf(await aud('tool=tmux_ssh_connect')) === 'a4', 'audit filters: outcome and tool')
check(keyOf(await aud('from=2026-12-01T08:02:00Z&to=2026-12-01T08:04:00Z')) === 'a3,a4,a5' && keyOf(await aud('from=2026-12-02')) === 'b1,b2,b3', 'audit filter by time (both ends included)')
const rejectedRows = (await aud('kind=tool_call_started')).items
check(rejectedRows.some((r) => r.number === 7 && r.rejected_rule === 'bearer_value' && r.ts === null && r.user === null && r.kind === 'tool_call_started'), 'a record the intake refused is a row with its rule, number and kind and none of its content', JSON.stringify(rejectedRows.at(-1)))
const audDesc = await get('mgr', '/api/manager/audit?limit=3')
check(audDesc.data.items.length === 3 && audDesc.data.items[0].ts === '2026-12-02T08:02:00.000Z' && audDesc.data.total === 10 && audDesc.data.sort === 'ts' && audDesc.data.order === 'desc', 'the default is newest first, paged by limit')
const audP = [await get('mgr', '/api/manager/audit?limit=4&sort=kind&order=asc&page=1'), await get('mgr', '/api/manager/audit?limit=4&sort=kind&order=asc&page=2'), await get('mgr', '/api/manager/audit?limit=4&sort=kind&order=asc&page=3')]
check(audP.map((p) => p.data.items.length).join() === '4,4,2' && new Set(audP.flatMap((p) => p.data.items.map((r) => `${r.device.id}/${r.number}`))).size === 10, 'audit paging covers the ten records once')
for (const q of ['outcome=great', 'limit=201', 'sort=hash', 'from=soon', 'device_id=x']) check((await get('mgr', `/api/manager/audit?${q}`)).status === 400, `audit: ${q} is refused (400)`)
const chains = await get('mgr', '/api/manager/audit/chains')
const chainA = chains.data?.items?.find((c) => c.device.id === devA.deviceId)
const chainB = chains.data?.items?.find((c) => c.device.id === devB.deviceId)
check(chains.data?.total === 2 && chainA && !chainA.intact && chainA.stored === 7 && chainA.continuous_to === 3 && chainA.break_count === 1 && chainA.breaks[0].number === 4 && chainA.breaks[0].reason === 'broken_link' && chainA.owner.id === opA.id && chainA.head === auditA[6].hash,
  'the chain of device A is continuous up to 3 and broken at 4 (broken_link); it holds 7 records', JSON.stringify(chainA))
check(chainB?.intact && chainB.stored === 3 && chainB.continuous_to === 3 && chainB.break_count === 0 && chainB.head === auditB[2].hash, 'the chain of device B is intact up to 3')
check(ids(await get('mgr', '/api/manager/audit/chains?broken=1'), 'device').map((d) => d.id).join() === devA.deviceId && ids(await get('a', '/api/manager/audit/chains'), 'device').map((d) => d.id).join() === devA.deviceId && ids(await get('b', '/api/manager/audit/chains'), 'device').map((d) => d.id).join() === devB.deviceId,
  'the broken-only filter lists device A; an operator sees the chain of their own device only')
const rec4 = await get('mgr', `/api/manager/audit/${devA.deviceId}/4`)
check(rec4.data?.record.number === 4 && rec4.data.record.outcome === 'refused' && rec4.data.payload?.hash === auditA[3].hash && rec4.data.payload.data.tool === 'tmux_ssh_connect' && rec4.data.chain_break?.reason === 'broken_link', 'one audit record with its stored payload and the chain break it caused', rec4.text.slice(0, 300))
// A record written by a core carries `core: {instance, host, account}` in its context (data.context.core): the list and the detail return it.
const coreList = await get('mgr', '/api/manager/audit?limit=200')
const coreRow = (d, n) => coreList.data?.items.find((r) => r.device.id === d.deviceId && r.number === n)
check(JSON.stringify(Object.entries(coreRow(devB, 3)?.core ?? {}).sort()) === JSON.stringify([['account', 'ops'], ['host', 'jump01.example.invalid'], ['instance', 'core-1']]) && coreRow(devB, 1)?.core === null && coreRow(devA, 1)?.core === null, 'the audit list returns core {instance, host, account} for a record written by a core and null for the others', JSON.stringify(coreRow(devB, 3)?.core))
const recCore = await get('mgr', `/api/manager/audit/${devB.deviceId}/3`)
check(recCore.data?.record.core?.host === 'jump01.example.invalid' && recCore.data.payload?.data?.context?.core?.account === 'ops' && recCore.data.chain_break === null, 'the audit record detail returns core and keeps the context in the stored payload (the chain is still valid)')
check(coreRow(devB, 3)?.device && !('kind' in coreRow(devB, 3).device) && 'host' in coreRow(devB, 3).device && 'account' in coreRow(devB, 3).device, 'the device in an audit row carries host and account')
const rec7 = await get('mgr', `/api/manager/audit/${devA.deviceId}/7`)
check(rec7.data?.record.rejected_rule === 'bearer_value' && rec7.data.payload === null && rec7.data.chain_break === null, 'the detail of a refused record has no payload')
check((await get('mgr', `/api/manager/audit/${devA.deviceId}/99`)).status === 404 && (await get('mgr', `/api/manager/audit/${devA.deviceId}/x`)).status === 400 && (await get('b', `/api/manager/audit/${devA.deviceId}/1`)).status === 404, 'an unknown record is 404, a bad number 400, another operator\'s record 404')
check(keyOf((await get('a', '/api/manager/audit?limit=200&sort=ts&order=asc')).data) === 'a1,a2,a3,a4,a5,a6,a7' && (await get('b', '/api/manager/audit')).data.total === 3, 'an operator sees only their own audit records')

// ---- issues ----
const isAll = await get('mgr', '/api/manager/issues?limit=200&sort=id&order=asc')
const row = (id, dev) => isAll.data?.items?.find((r) => r.issue_id === id && r.device.id === dev)
check(isAll.data?.total === 6 && ids(isAll, 'issue_id').join() === 'ar-1,fk-1,fk-1,fk-3,fk-9,gn-1', 'the manager lists the issues of every database: the full export replaced the events (no fk-2, no ghost), the delete hid fk-4', ids(isAll, 'issue_id').join())
check(row('fk-1', devA.deviceId)?.title === 'Fix backup job (after restore)' && row('fk-1', devA.deviceId).status === 'open' && row('fk-1', devA.deviceId).system_id === S1 && row('fk-1', devA.deviceId).database_id === DB1 &&
  row('fk-1', devA.deviceId).labels.join() === 'backup' && row('fk-1', devA.deviceId).uploaded_by.id === opA.id && row('fk-1', devB.deviceId)?.title === 'Fix backup job (copy on station B)', 'an issue is what the export said, with database, system and uploader; the copy of the other station is its own row')
check(row('fk-3', devA.deviceId)?.status === 'closed' && row('fk-3', devA.deviceId).closed_at === '2026-12-01T11:00:00.000Z' && row('fk-3', devA.deviceId).title === 'Renew the VPN licence' && row('fk-3', devA.deviceId).assignee === 'bob',
  'events after the export are applied; the stale event and the refused one are not', JSON.stringify(row('fk-3', devA.deviceId)))
check(row('fk-9', devA.deviceId)?.title === null && row('gn-1', devA.deviceId)?.system_id === null && row('ar-1', devA.deviceId)?.database_id === 'area:ops', 'a withheld issue keeps its identity only; the general and area databases have no system')
const is = async (q) => ids(await get('mgr', `/api/manager/issues?${q}&limit=200&sort=id&order=asc`), 'issue_id').join()
check((await is(`system=${S1}`)) === 'fk-1,fk-1,fk-3,fk-9' && (await is('status=closed')) === 'fk-3' && (await is('priority=3')) === 'ar-1,fk-3' && (await is('assignee=bob')) === 'fk-3' && (await is('label=vpn')) === 'fk-3' &&
  (await is('q=VPN')) === 'fk-3' && (await is('q=backup')) === 'fk-1,fk-1' && (await is('type=chore&include_deleted=1')) === 'fk-4' && (await is('include_deleted=1')) === 'ar-1,fk-1,fk-1,fk-3,fk-4,fk-9,gn-1' &&
  (await is(`device=${devB.deviceId}`)) === 'fk-1' && (await is('database=general')) === 'gn-1' && (await is(`system=${S1}&status=open&priority=1`)) === 'fk-1,fk-1',
  'issue filters: system, status, priority, assignee, label, text in the title, type, deleted, device, database')
check(ids(await get('mgr', '/api/manager/issues?sort=title&order=asc'), 'title')[0] === 'Fix backup job (after restore)' && ids(await get('mgr', '/api/manager/issues?sort=priority&order=asc&limit=2'), 'priority').join() === '1,1' &&
  ids(await get('mgr', '/api/manager/issues?sort=updated_at&order=desc&limit=1'), 'issue_id')[0] === 'fk-3', 'issue sort by title, priority and update time')
const isP1 = await get('mgr', '/api/manager/issues?limit=4&sort=id&order=asc')
const isP2 = await get('mgr', '/api/manager/issues?limit=4&sort=id&order=asc&page=2')
check(isP1.data.items.length === 4 && isP2.data.items.length === 2 && isP1.data.total === 6, 'issue paging: 4 and 2 of 6')
for (const q of ['priority=12', 'priority=high', 'sort=labels', 'include_deleted=maybe', `q=${'x'.repeat(201)}`, 'updated_from=x']) check((await get('mgr', `/api/manager/issues?${q}`)).status === 400, `issues: ${q.slice(0, 30)} is refused (400)`)
const detailIssue = await get('mgr', `/api/manager/issues/${devA.deviceId}/${encodeURIComponent(DB1)}/fk-3`)
check(detailIssue.data?.issue.title === 'Renew the VPN licence' && detailIssue.data.database.journal_position === 6 && detailIssue.data.database.last_export_id === 'exp-6' && detailIssue.data.events.total === 2 &&
  detailIssue.data.events.items.map((e) => `${e.seq}:${e.op}`).join() === '2:update,3:update', 'one issue with its events and the position of its database copy (the refused event is not among them)', detailIssue.text.slice(0, 300))
const detailFk1 = await get('mgr', `/api/manager/issues/${devA.deviceId}/${encodeURIComponent(DB1)}/fk-1`)
check(detailFk1.data?.events.items.map((e) => `${e.seq}:${e.op}`).join() === '1:create,3:update' && detailFk1.data.events.items[0].record.issue.title === 'Fix backup job', 'the events of an issue are listed from before the lost continuity too')
check((await get('mgr', `/api/manager/issues/${devA.deviceId}/${encodeURIComponent(DB1)}/fk-2`)).status === 404 && (await get('b', `/api/manager/issues/${devA.deviceId}/${encodeURIComponent(DB1)}/fk-1`)).status === 404 &&
  (await get('mgr', `/api/manager/issues/${devA.deviceId}/${encodeURIComponent(DB1)}/fk-1?limit=1&page=2`)).data?.events.items[0].seq === 3, 'an unknown issue is 404 (also for another operator); events page')
check((await get('a', '/api/manager/issues')).data.total === 5 && ids(await get('b', '/api/manager/issues'), 'issue_id').join() === 'fk-1' && (await get('b', `/api/manager/issues?device=${devA.deviceId}`)).data.total === 0, 'an operator sees only the issues their device uploaded')

// ---- knowledge base ----
const sysAll = await get('mgr', '/api/manager/knowledge/systems?sort=system_id&order=asc')
const sys = (id) => sysAll.data?.items?.find((s) => s.system_id === id)
check(sysAll.data?.total === 3 && ids(sysAll, 'system_id').join() === `${NIL},${S1},${S2}` && sys(NIL).unassigned === true && sys(S1).unassigned === false, 'the manager lists three systems: the unassigned one and two real ones', sysAll.text.slice(0, 300))
check(sys(S1).hosts === 2 && sys(S1).current_facts === 3 && sys(S1).documents === 1 && sys(S1).notes === 1 && sys(NIL).hosts === 0 && sys(S2).hosts === 1 && sys(S2).current_facts === 1, 'a system counts its hosts (the stations of this scenario are old: their facts and host_placed give the placements, a placed host moved in), current facts (a gone key and a superseded value not counted), documents and notes', JSON.stringify(sys(S1)))
check(ids(await get('mgr', `/api/manager/knowledge/systems?q=${S2.slice(0, 8)}`), 'system_id').join() === S2 && ids(await get('mgr', '/api/manager/knowledge/systems?sort=last_seen_at&order=desc&limit=1'), 'system_id').join() === S2 && (await get('mgr', '/api/manager/knowledge/systems?limit=2&page=2')).data.items.length === 1, 'system search, sort and paging')
for (const q of ['sort=hosts', 'limit=0', 'x=1']) check((await get('mgr', `/api/manager/knowledge/systems?${q}`)).status === 400, `systems: ${q} is refused (400)`)
const sysDetail = await get('mgr', `/api/manager/knowledge/systems/${S1}`)
check(sysDetail.data?.system.system_id === S1 && sysDetail.data.hosts.map((h) => h.host_id).sort().join() === `${H1},${H2}` && sysDetail.data.hosts.find((h) => h.host_id === H1).current_facts === 1 && sysDetail.data.hosts.find((h) => h.host_id === H2).current_facts === 2 && sysDetail.data.facts.total === 3 &&
  sysDetail.data.documents.length === 1 && sysDetail.data.documents[0].document_id === `system:${S1}` && sysDetail.data.documents[0].versions === 2 && sysDetail.data.documents[0].latest.sha256 === 'b'.repeat(64) && sysDetail.data.documents[0].notes === 1, 'one system with its hosts, facts and documents', sysDetail.text.slice(0, 500))
const f1 = sysDetail.data?.facts.items.find((f) => f.host_id === H1)
check(f1?.key === 'os.release.version_id' && f1.value === '13' && f1.command === 'read os.release.version_id' && f1.collected_at === '2026-12-01T12:04:00.000Z' && f1.collector === 'linux.identity' && f1.supersedes === F(1) && f1.gone_at === null, 'the current value of a key is its latest version, with the command, the date and the collector', JSON.stringify(f1))
const facts = async (q, who = 'mgr') => (await get(who, `/api/manager/knowledge/systems/${S1}/facts?${q}`)).data
check((await facts(`history=1&host=${H1}&key=os.release.version_id`)).items.map((f) => f.value).join() === '13,12', 'history=1 lists every stored version of a key, the newest first')
check((await facts('include_gone=1')).total === 4 && (await facts('include_gone=1')).items.find((f) => f.key === 'net.hostname' && f.host_id === H1)?.gone_at === '2026-12-01T12:05:00.000Z' && (await facts('')).total === 3, 'a key a later run no longer reported is gone: absent by default, listed with include_gone')
check((await facts(`host=${H2}`)).items.map((f) => f.key).join() === 'net.hostname,os.release.version_id' && (await facts('prefix=os.')).total === 2 && (await facts('q=HOSTNAME&include_gone=1')).total === 2 && (await facts('limit=1&sort=key&order=desc')).items.length === 1 && (await facts('limit=1&page=3')).items.length === 1,
  'fact filters: host (the placed host has its facts in the new system), prefix, text in the key; paging')
check((await get('mgr', `/api/manager/knowledge/systems/${S1}/facts?sort=value`)).status === 400 && (await get('mgr', '/api/manager/knowledge/systems/no-such-system')).status === 404 && (await get('b', `/api/manager/knowledge/systems/${S1}`)).status === 404, 'facts: a bad sort is 400; an unknown system is 404, also for an operator who uploaded nothing about it')
const docId = encodeURIComponent(`system:${S1}`)
const doc = await get('mgr', `/api/manager/knowledge/documents/${docId}`)
check(doc.data?.versions.map((v) => `${v.version}:${v.sha256[0]}:${v.bytes}`).join() === '1:a:1200,2:b:1500' && doc.data.notes.length === 1 && doc.data.notes[0].note_id === 'note-1' && doc.data.notes[0].text === 'Backups run at night' && doc.data.notes[0].refs.join() === 'os.release.version_id',
  'a document has two versions (hash and size) and its note; the refused note is not there', doc.text.slice(0, 400))
const v2 = await get('mgr', `/api/manager/knowledge/documents/${docId}/versions/2`)
const v1 = await get('mgr', `/api/manager/knowledge/documents/${docId}/versions/1`)
check(v2.data?.version.version === 2 && v2.data.previous.version === 1 && v2.data.changed === true && v2.data.versions === 2 && v2.data.text === null && v2.data.notes.length === 1 && v1.data?.previous === null && v1.data.changed === true && v1.data.version.sha256 === 'a'.repeat(64),
  'one version of a document: hash, size, the version before, whether it differs; the text is not uploaded', v2.text.slice(0, 300))
check((await get('mgr', `/api/manager/knowledge/documents/${docId}/versions/3`)).status === 404 && (await get('mgr', `/api/manager/knowledge/documents/${docId}/versions/x`)).status === 400 && (await get('mgr', '/api/manager/knowledge/documents/area%3Anone')).status === 404 && (await get('b', `/api/manager/knowledge/documents/${docId}`)).status === 404, 'a version beyond the last is 404, a bad number 400, an unknown document 404, a document of another operator 404')
const opAsys = await get('a', '/api/manager/knowledge/systems')
const opBsys = await get('b', '/api/manager/knowledge/systems')
check(ids(opAsys, 'system_id').sort().join() === `${NIL},${S1}` && ids(opBsys, 'system_id').join() === S2 && (await facts('', 'a')).total === 3 && (await facts('', 'b')).total === 0 && (await get('b', `/api/manager/knowledge/systems/${S2}`)).data?.facts.total === 2, 'an operator sees only the systems, hosts and facts their device uploaded')

const s2facts = (await get('mgr', `/api/manager/knowledge/systems/${S2}/facts`)).data
const alias = s2facts?.items.find((f) => f.key === 'net.hostname')
const proxy = s2facts?.items.find((f) => f.key === 'svc[nginx].role')
check(s2facts?.total === 2 && alias?.source === 'collected' && alias.value === 'srv3.example.test' && alias.conflict === true && alias.collected_value === 'srv3.example.test' && alias.agent?.value === 'srv3-alias.example.test' && alias.agent.channel === 'ssh' && alias.agent.session === 'ai-web03' && alias.agent.author === 'claude:conv-b' && alias.agent.basis === 'systemctl status nginx' && alias.agent.recorded_at === '2026-12-02T12:02:00.000Z' &&
  proxy?.source === 'agent' && proxy.conflict === false && proxy.value === 'reverse proxy' && proxy.collector === null && (await get('a', `/api/manager/knowledge/systems/${S2}`)).status === 404,
  'agents\' facts are listed beside the collected ones: a key only an agent recorded has source "agent", a differing value is a conflict and the collected value is the one shown; another operator sees nothing of them', JSON.stringify(s2facts?.items))

// ---- the ticket lifetime ----
const setGet = await get('mgr', '/api/manager/settings/ticket-lifetime')
check(setGet.status === 200 && setGet.data?.seconds === 86400 && setGet.data.min === 60 && setGet.data.max === 2592000, 'a manager reads the ticket lifetime at the manager path', setGet.text)
const setPut = await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.mgr, json: { seconds: 7200 } })
check(setPut.status === 200 && (await get('mgr', '/api/admin/settings/ticket-lifetime')).data?.seconds === 7200, 'a manager sets it at the manager path; the administrator path shows the same value', setPut.text)
check((await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.mgr, json: { seconds: 5 } })).status === 400 && (await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.mgr, json: { seconds: 60.5 } })).status === 400 &&
  (await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.mgr, json: { seconds: 2592001 } })).status === 400 && (await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.mgr, json: {} })).status === 400, 'a value outside the range, a fraction and a missing value are refused (400)')
check((await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.a, json: { seconds: 3600 } })).status === 403 && (await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.norole, json: { seconds: 3600 } })).status === 403 && (await http('PUT', '/api/manager/settings/ticket-lifetime', { json: { seconds: 3600 } })).status === 401, 'an operator and a user without a role get 403, a caller without a session 401')
check((await http('GET', '/api/admin/users', { jar: jars.mgr })).status === 403 && (await http('GET', '/api/admin/users', { jar: jars.admin })).status === 200, 'the other administrator settings stay closed to managers (users: 403 for a manager, 200 for the administrator)')
await http('PUT', '/api/manager/settings/ticket-lifetime', { jar: jars.admin, json: { seconds: 86400 } })
check((await get('admin', '/api/manager/settings/ticket-lifetime')).data?.seconds === 86400, 'the administrator may set it too (restored to 24 hours)')

// ---- a repeated upload changes nothing ----
const snapshotRoutes = ['/api/manager/incidents?limit=200', '/api/manager/audit?limit=200', '/api/manager/audit/chains', '/api/manager/issues?limit=200&include_deleted=1', '/api/manager/knowledge/systems', `/api/manager/knowledge/systems/${S1}`,
  `/api/manager/knowledge/systems/${S1}/facts?history=1`, `/api/manager/knowledge/documents/${docId}`, '/api/manager/incidents/summary']
const before = await Promise.all(snapshotRoutes.map(async (r) => (await get('mgr', r)).text))
const flagsBefore = (await get('mgr', '/api/sync/flags?limit=500')).data.total
const repeats = []
for (const [dev, stream, payloads, up] of [[devA, 'incidents', incidentsA, ups.incA], [devB, 'incidents', incidentsB, ups.incB], [devA, 'audit', auditA, ups.audA], [devB, 'audit', auditB, ups.audB],
  [devA, 'beads', beadsA, ups.beaA], [devB, 'beads', beadsB, ups.beaB], [devA, 'kb', kbA, ups.kbA], [devB, 'kb', kbB, ups.kbB]]) {
  const res = await http('POST', '/api/sync/batch', { headers: { authorization: `Bearer ${dev.token}` }, json: { v: 1, stream, items: up.items } })
  repeats.push(res.status === 200 && res.data.results.every((r) => r.status === 'duplicate' || r.status === 'rejected'))
}
check(repeats.every(Boolean), 'the second upload of every batch is answered duplicate or rejected, as before')
const after = await Promise.all(snapshotRoutes.map(async (r) => (await get('mgr', r)).text))
check(before.every((text, i) => text === after[i]) && (await get('mgr', '/api/sync/flags?limit=500')).data.total === flagsBefore, 'after the repeated upload every answer of the manager API is the same, and no new flag was raised', snapshotRoutes.filter((_, i) => before[i] !== after[i]).join())

// ---- more items after the first read: the views follow ----
const more = await send(devB, 'incidents', [decision('inc-b1', 'dismissed', 'user-b', '2026-12-03T10:00:00.000Z')])
const updatedB = await get('b', '/api/manager/incidents')
check(stored(more) && updatedB.data.items[0].state === 'dismissed' && (await get('mgr', '/api/manager/incidents?state=open')).data.total === 0, 'a decision uploaded later changes the incident\'s state in every view')

// ---- web sessions: an origin is the place of a record or an incident (crates/web-tools, crates/feed) ----
// The application has no machine for a web page: it writes the origin as the system and the host. The records and the incident
// are uploaded after the checks above, so none of the counts above changes; they continue the chain of device B.
const ORIGIN = 'https://panel.example.test'
const webRecords = (() => {
  let prev = auditB.at(-1).hash
  return [
    { kind: 'web_opened', data: { origin: ORIGIN, session: 'web-1' } },
    { kind: 'web_navigated', data: { tab: 1, origin: ORIGIN, url: `${ORIGIN}/login`, by: 'user', cause: 'typed' } },
    { kind: 'web_origin_allowed', data: { origin: ORIGIN, by: 'user' } },
    { kind: 'web_certificate', data: { origin: ORIGIN, outcome: 'cancelled' } },
  ].map((spec, i) => {
    const seq = auditB.length + 1 + i
    const record = sealAudit({
      v: 1, seq, prev, ts: `2026-12-05T08:0${i}:00.000Z`, device: devB.deviceId, user: 'user-b', conversation: 'conv-web-1', system: ORIGIN, host: ORIGIN, session: 'web-1',
      kind: spec.kind, data: spec.data,
    })
    prev = record.hash
    return record
  })
})()
const webIncident = incident('inc-web-1', { user: 'user-b', conversation: 'conv-web-1', system: ORIGIN, host: ORIGIN, session: 'web-1', at: '2026-12-05T09:00:00.000Z', route: 'tool_result', rule: 'text.secret.password' })
webIncident.location.origin.tool = 'tmux_web_snapshot'
const upWebAudit = await send(devB, 'audit', webRecords)
const upWebIncident = await send(devB, 'incidents', [webIncident])
check(stored(upWebAudit) && upWebAudit.res.data.chain_breaks.length === 0 && stored(upWebIncident), 'four web audit records and a web incident are stored, the chain of device B goes on without a break', JSON.stringify(upWebAudit.res.data))
const webAudit = (await get('mgr', `/api/manager/audit?system=${encodeURIComponent(ORIGIN)}&sort=ts&order=asc&limit=200`)).data
check(webAudit?.total === 4 && webAudit.items.map((r) => r.kind).join() === 'web_opened,web_navigated,web_origin_allowed,web_certificate' &&
  webAudit.items.every((r) => r.system === ORIGIN && r.host === ORIGIN && r.session === 'web-1' && r.user === 'user-b' && r.device.name === 'views-laptop-b'),
  'the audit view lists the web records with the origin as system and host and the web session', JSON.stringify(webAudit?.items?.[0]))
check((await get('mgr', `/api/manager/audit?host=${encodeURIComponent(ORIGIN)}&kind=web_navigated`)).data?.total === 1 && (await get('mgr', '/api/manager/audit?kind=web_certificate')).data?.total === 1 &&
  (await get('b', '/api/manager/audit')).data.total === 7 && (await get('a', '/api/manager/audit')).data.total === 7, 'the web kinds filter the audit view, and an operator sees the web records of their own device only')
const webOne = await get('mgr', `/api/manager/audit/${devB.deviceId}/${auditB.length + 2}`)
check(webOne.data?.record.kind === 'web_navigated' && webOne.data.record.system === ORIGIN && webOne.data.payload?.data.cause === 'typed', 'one web record keeps its origin and its data', webOne.text.slice(0, 300))
const webInc = (await get('mgr', `/api/manager/incidents?system=${encodeURIComponent(ORIGIN)}`)).data
check(webInc?.total === 1 && webInc.items[0].incident_id === 'inc-web-1' && webInc.items[0].system === ORIGIN && webInc.items[0].host === ORIGIN && webInc.items[0].session === 'web-1' && webInc.items[0].origin.tool === 'tmux_web_snapshot',
  'the incident of a web page has the origin as system and host and the web tool as its origin', JSON.stringify(webInc?.items?.[0]))
check((await get('mgr', '/api/manager/incidents')).data?.total === 5 && (await get('a', '/api/manager/incidents')).data?.total === 3, 'the web incident is one more in the manager\'s list and not in the other operator\'s')
// The pages resolve a kind through the catalogue `auditKind` and show an origin (`isOrigin`) as a page. The kinds the test uploaded must
// have a label in both catalogues and be offered by the filter, and the origin must have the shape the pages treat as one.
const catalogues = ['en', 'pl'].map((lang) => JSON.parse(readFileSync(new URL(`../i18n/locales/${lang}.json`, import.meta.url), 'utf8')))
const kindsSource = readFileSync(new URL('../app/utils/kinds.ts', import.meta.url), 'utf8')
const sentKinds = [...new Set(webAudit.items.map((r) => r.kind))]
check(sentKinds.length === 4 && sentKinds.every((k) => catalogues.every((c) => typeof c.auditKind?.[k] === 'string' && c.auditKind[k] !== k) && kindsSource.includes(`'${k}'`)) && /^https?:\/\/[^\s/?#]+$/i.test(ORIGIN),
  'every uploaded web kind has an English and a Polish label (not the raw key) and an entry in the kind filter; the origin is shown as a page')

// ---- the chain list is filtered, sorted and paged by the database; the break count and the listed breaks of a device are bounded ----
// Device C (an operator's) uploads 55 records that all break the chain; the first 50 breaks are listed, all 55 are counted.
const devC = await enrol('views-laptop-c', opB)
const chainC = Array.from({ length: 55 }, (_, i) => sealAudit({ v: 1, seq: i + 1, prev: sha(`wrong-prev-${i}`), ts: '2026-12-06T08:00:00.000Z', device: devC.deviceId, user: 'user-b', kind: 'login', data: {} }))
const upChainC = await send(devC, 'audit', chainC)
check(stored(upChainC) && upChainC.res.data.chain_breaks.length === 55, 'device C uploads 55 records that all break the chain', JSON.stringify(upChainC.res.data).slice(0, 200))
const bigFirst = await get('mgr', '/api/manager/audit/chains?sort=stored&order=desc&limit=1')
const bigItem = bigFirst.data?.items?.[0]
check(bigFirst.data?.total === 3 && bigFirst.data.items.length === 1 && bigItem?.device.id === devC.deviceId && bigItem.break_count === 55 && bigItem.breaks.length === 50 && bigItem.breaks[0].number === 1 && bigItem.breaks[49].number === 50 && bigItem.continuous_to === 0 && bigItem.head === chainC[54].hash,
  'chains: one page of the devices (sorted by stored count, in the database); a device with 55 breaks lists the first 50 and counts 55', JSON.stringify({ ...bigItem, breaks: bigItem?.breaks?.length }).slice(0, 300))
const secondPage = await get('mgr', '/api/manager/audit/chains?sort=stored&order=desc&limit=1&page=2')
check(secondPage.data?.total === 3 && secondPage.data.items.length === 1 && [devA.deviceId, devB.deviceId].includes(secondPage.data.items[0].device.id) && secondPage.data.items[0].stored === 7, 'chains: the second page is a device with the next-largest stored count (7; A and B tie)', secondPage.text.slice(0, 200))
const brokenPaged = await get('mgr', '/api/manager/audit/chains?broken=1&limit=1&page=2')
check(brokenPaged.data?.total === 2 && brokenPaged.data.items.map((c) => c.device.id).join() === devC.deviceId, 'chains: the broken-only filter counts and pages in the database (devices A and C; page 2 is C)', brokenPaged.text.slice(0, 200))
const opChains = await get('b', '/api/manager/audit/chains?sort=device&order=desc')
check(opChains.data?.total === 2 && opChains.data.items.map((c) => c.device.id).join() === [devC.deviceId, devB.deviceId].join() && opChains.data.items[0].owner.id === opB.id, 'chains: an operator\'s list is limited to the operator\'s own devices, in name order descending', opChains.text.slice(0, 200))

// ---- nothing refused or secret-shaped in any answer ----
const all = answers.join('\n')
check(SECRETS.every((s) => !all.includes(s)) && !/Bearer\s+[A-Za-z0-9._~+/=-]{20,}/.test(all) && !/eyJ[A-Za-z0-9_-]{8,}\.eyJ/.test(all) && !/PRIVATE KEY/.test(all) && !all.includes('Ab1xAb1x'),
  `none of the ${answers.length} answers holds a refused payload or secret-shaped text`)
check(!all.includes('fake-correlation-key') && !all.includes('[REDACTED:'), 'no answer holds the correlation key or a redaction marker of an incident')

process.exit(fails > 0 ? 1 : 0)
