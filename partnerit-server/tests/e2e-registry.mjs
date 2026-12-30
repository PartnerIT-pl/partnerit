// End-to-end scenario of the registry of systems (the `registry` stream, the device lookup and download, and the
// manager's registry views) against a running production build (started by tests/e2e.sh, after e2e-sync.mjs).
// Station A names a system, records a host with its fingerprint and uploads facts and notes; station B looks the host up
// by fingerprint and downloads the description. One PASS/FAIL line per assertion. Every name, host and fingerprint is
// visibly fake, and the secret-shaped strings are assembled at run time and appear only in uploads the intake refuses.
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, sealAudit } from './lib/fake.mjs'
import { makeClient } from './lib/client.mjs'

const B = process.env.E2E_BASE_URL
const ADMIN_SECRET = readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim()
let fails = 0
const check = (ok, message, detail = '') => { console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${String(detail).slice(0, 700)})` : ''}`); if (!ok) fails++ }
const sha = (value) => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex')
const { http, signIn, createUser, registerDevice, login } = makeClient(B)

const BEARER = `Bearer ${'Rg7q'.repeat(7)}`
const answers = [] // the text of every answer, scanned at the end

// ---- accounts and devices ----
const adminJar = await signIn(ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_SECRET)
const mgr = await createUser(adminJar, 'mgr-registry@example.invalid', ['manager'])
const opA = await createUser(adminJar, 'op-a-registry@example.invalid', ['operator'])
const opB = await createUser(adminJar, 'op-b-registry@example.invalid', ['operator'])
const jars = { mgr: await signIn(mgr.email, USER_PASSWORD, mgr.secret), a: await signIn(opA.email, USER_PASSWORD, opA.secret), b: await signIn(opB.email, USER_PASSWORD, opB.secret) }
const enrol = async (name, user) => {
  const deviceId = await registerDevice(name)
  return { deviceId, name, token: (await login({ deviceId, email: user.email, secret: user.secret })).access_token, next: { kb: 1, registry: 1 } }
}
const devA = await enrol('registry-laptop-a', opA)
const devB = await enrol('registry-laptop-b', opB)
const devC = await enrol('registry-laptop-c', opB)

async function send(dev, stream, payloads) {
  const items = payloads.map((payload, i) => ({ number: dev.next[stream] + i, sha256: sha(payload), payload }))
  const res = await http('POST', '/api/sync/batch', { headers: { authorization: `Bearer ${dev.token}` }, json: { v: 1, stream, items } })
  if (res.status === 200) dev.next[stream] += payloads.length
  return { res, items, stream, dev }
}
const stored = (up) => up.res.status === 200 && up.res.data.results.every((r) => r.status === 'stored')
const device = async (dev, method, path, json) => {
  const res = await http(method, path, { headers: dev ? { authorization: `Bearer ${dev.token}` } : {}, json })
  answers.push(res.text)
  return res
}
const lookup = (dev, fingerprints, machineName) => device(dev, 'POST', '/api/sync/registry/lookup', { v: 1, fingerprints, ...(machineName ? { machine_name: machineName } : {}) })
const download = (dev, system, q = '') => device(dev, 'GET', `/api/sync/registry/systems/${system}${q}`)
const get = async (who, path) => {
  const res = await http('GET', path, { jar: jars[who] })
  answers.push(res.text)
  return res
}

// ---- the data (shapes of crates/feed/src/registry.rs and crates/kb/src/changes.rs) ----
const S = '5e5e5e5e-0000-4000-8000-0000000000a1'
const S3 = '5e5e5e5e-0000-4000-8000-0000000000a3'
const S4 = '5e5e5e5e-0000-4000-8000-0000000000b4'
const S5 = '5e5e5e5e-0000-4000-8000-0000000000b5'
const HA = 'a0a0a0a0-0000-4000-8000-0000000000a1'
const HX = 'a0a0a0a0-0000-4000-8000-0000000000a3'
const HB = 'b0b0b0b0-0000-4000-8000-0000000000b1'
const HY = 'b0b0b0b0-0000-4000-8000-0000000000b4'
const HZ = 'b0b0b0b0-0000-4000-8000-0000000000b5'
const FP1 = 'SHA256:ZmFrZWZpbmdlcnByaW50LW9uZS1mb3ItdGVzdHMtMDAx'
const FP3 = 'SHA256:ZmFrZWZpbmdlcnByaW50LXRocmVlLWZvci10ZXN0cy0z'
const FP_UNKNOWN = 'SHA256:bm9ib2R5LWtub3dzLXRoaXMtZmluZ2VycHJpbnQtMDA'
const fp = (value) => ({ kind: 'ssh-host-key', algorithm: 'ED25519', value })
let seq = 0
const reg = (kind, body, at) => ({ seq: ++seq, at: at ?? `2026-12-05T10:${String(seq).padStart(2, '0')}:00.000Z`, kind, ...body })
const regA = [
  reg('system_created', { system_id: S, name: 'Billing', prefix: 'bil', areas: ['finance'], created_by: 'user-a' }),
  reg('host_created', { host_id: HA, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp(FP1)] }),
  reg('host_assigned', { host_id: HA, system_id: S }),
  reg('host_address_added', { host_id: HA, address: '192.0.2.10:22' }),
  reg('host_reached', { host_id: HA, instance: 'core-aaaa', core_host: 'jump1', account: 'ann' }, '2026-12-05T10:30:00.000Z'),
  reg('system_created', { system_id: S3, name: 'Operations', prefix: 'ops', area: null, created_by: 'user-a' }),
  reg('host_created', { host_id: HX, machine_name: 'app01', address: 'app01.example.test:22', fingerprints: [fp(FP3)] }),
  reg('host_assigned', { host_id: HX, system_id: S3 }),
  // A stub the application withheld, and an item with a secret-shaped name that the intake must refuse.
  reg('system_renamed', { system_id: S3, withheld: { reason: 'secret', rule: 'text.secret.token' } }),
  reg('system_renamed', { system_id: S3, name: `Ops ${BEARER}` }),
]
const fact = (id, host, key, value, at) => ({ id, host_id: host, key, value, collector: 'linux.identity', command: `read ${key}`, collected_at: at, confidence: 'read' })
const F = (n) => `ffffffff-0000-4000-8000-0000000000${n}`
const kbA = [
  { seq: 1, at: '2026-12-05T11:01:00Z', system_id: S, kind: 'fact_added', fact_id: F('a1'), host_id: HA, fact: fact(F('a1'), HA, 'os.release.pretty_name', 'Debian GNU/Linux 12 (bookworm)', '2026-12-05T11:01:00Z') },
  { seq: 2, at: '2026-12-05T11:02:00Z', system_id: S, kind: 'fact_added', fact_id: F('a2'), host_id: HA, fact: fact(F('a2'), HA, 'net.hostname', 'web01', '2026-12-05T11:02:00Z') },
  { seq: 3, at: '2026-12-05T11:03:00Z', system_id: S, kind: 'fact_added', fact_id: F('a3'), host_id: HA, fact: fact(F('a3'), HA, 'svc.old', 'yes', '2026-12-05T11:03:00Z') },
  { seq: 4, at: '2026-12-05T11:04:00Z', system_id: S, kind: 'fact_gone', fact_id: F('a3'), host_id: HA, gone_at: '2026-12-05T11:04:00Z' },
  { seq: 5, at: '2026-12-05T11:05:00Z', system_id: S, kind: 'note_added', document_id: `system:${S}`, note_id: F('n1'), note: { id: F('n1'), document_id: `system:${S}`, kind: 'observation', text: 'Invoices are printed at night', basis: 'crontab', author: 'user-a', created_at: '2026-12-05T11:05:00Z', refs: [] } },
  { seq: 6, at: '2026-12-05T11:06:00Z', system_id: S, kind: 'note_added', document_id: `host:${HA}`, note_id: F('n2'), note: { id: F('n2'), document_id: `host:${HA}`, kind: 'conclusion', text: 'Front web server', basis: 'facts', author: 'user-a', created_at: '2026-12-05T11:06:00Z', refs: [] } },
  { seq: 7, at: '2026-12-05T11:07:00Z', system_id: S, kind: 'access_entry_deleted', document_id: `host:${HA}`, host_id: HA, protocol: 'web', entry: 'old-panel', deleted_at: '2026-12-05T11:07:00Z' },
]

// ---- A uploads ----
const upRegA = await send(devA, 'registry', regA)
check(upRegA.res.status === 200 && upRegA.res.data.results.filter((r) => r.status === 'stored').length === regA.length - 1 && upRegA.res.data.results.at(-1).status === 'rejected',
  'station A uploads its registry; the item with a secret-shaped name is refused, the others are stored', upRegA.res.text)
const upKbA = await send(devA, 'kb', kbA)
check(stored(upKbA), 'station A uploads facts and notes of the host, and a way in that the person deleted', upKbA.res.text)
const state = await http('GET', '/api/sync/state', { headers: { authorization: `Bearer ${devA.token}` } })
check(state.data?.streams?.registry?.acked === regA.length, 'the state answer lists the registry stream with what was acknowledged', state.text)

// ---- B looks the host up by fingerprint ----
const found = await lookup(devB, [fp(FP1), { kind: 'rdp-certificate', value: 'SHA256:bm90aGluZw' }], 'WEB01')
const sys = found.data?.systems?.[0]
check(found.status === 200 && found.data.v === 1 && found.data.systems.length === 1 && sys.system_id === S && sys.name === 'Billing' && sys.prefix === 'bil' && JSON.stringify(sys.areas) === '["finance"]' && sys.collision === false,
  'a lookup by fingerprint answers the system with its name, prefix and groups', found.text)
const host = sys?.hosts?.[0]
check(host?.host_id === HA && host.machine_name === 'web01' && host.same_machine_name === true && host.matched.length === 1 && host.matched[0].value === FP1,
  'the answer names the matching host, the matched fingerprint, and that the machine names agree (case ignored)', JSON.stringify(host))
// The latest fact read on the host (11:03, later reported gone: it was still read then) is later than its last registry change.
check(host?.last_seen_at === '2026-12-05T11:03:00.000Z' && host.last_seen_by.device?.name === 'registry-laptop-a' && host.last_seen_by.user?.id === opA.id,
  'the host was last seen through the latest fact, by station A and its user', JSON.stringify(host))
const none = await lookup(devB, [fp(FP_UNKNOWN)])
check(none.status === 200 && none.data.v === 1 && none.data.systems.length === 0, 'a lookup with an unknown fingerprint returns no system', none.text)
check((await lookup(null, [fp(FP1)])).status === 401, 'a lookup without a token is refused with 401')
check((await device(devB, 'POST', '/api/sync/registry/lookup', { v: 1, fingerprints: [] })).status === 400, 'a lookup without fingerprints is refused with 400')
check((await device(devB, 'POST', '/api/sync/registry/lookup', { v: 1, fingerprints: Array.from({ length: 21 }, (_, i) => fp(`SHA256:x${i}`)) })).status === 400, 'a lookup with more than 20 fingerprints is refused with 400')
check((await device(devB, 'POST', '/api/sync/registry/lookup', { v: 1, fingerprints: [{ kind: 'password', value: 'x' }] })).status === 400, 'a lookup with an unknown fingerprint kind is refused with 400')

// ---- B downloads the description ----
const desc = await download(devB, S)
const d = desc.data
check(desc.status === 200 && d.v === 1 && d.system.name === 'Billing' && d.system.prefix === 'bil' && JSON.stringify(d.system.areas) === '["finance"]',
  'the download answers the registry entry of the system', desc.text)
check(d.hosts?.length === 1 && d.hosts[0].host_id === HA && d.hosts[0].machine_name === 'web01' && d.hosts[0].fingerprints[0].value === FP1 && d.hosts[0].addresses.includes('192.0.2.10:22'),
  'the download lists the host with its machine name, addresses and fingerprints', JSON.stringify(d.hosts))
check(d.facts?.total === 2 && d.facts.items.map((f) => f.key).join() === 'net.hostname,os.release.pretty_name' && d.facts.items.every((f) => f.command && f.collected_at && f.device?.name === 'registry-laptop-a'),
  'the download holds the current facts with command, date and device; the gone fact is not among them', JSON.stringify(d.facts))
check(d.notes_total === 2 && d.notes.map((n) => n.text).join('|') === 'Invoices are printed at night|Front web server' && !('text' in d.system) && !JSON.stringify(d).includes('"sha256"'),
  'the download holds the notes of the system\'s and the host\'s documents and no document text', JSON.stringify(d.notes))
check(JSON.stringify(d.hosts?.[0]?.reachable_from) === JSON.stringify([{ instance: 'core-aaaa', host: 'jump1', account: 'ann', last_connected_at: '2026-12-05T10:30:00.000Z' }]),
  'the download names, for each host, the cores of the organisation it is reached from', JSON.stringify(d.hosts?.[0]))
const page2 = await download(devB, S, '?page=2&limit=1')
check(page2.status === 200 && page2.data.facts.items.length === 1 && page2.data.facts.items[0].key === 'os.release.pretty_name' && page2.data.facts.page === 2 && page2.data.facts.total === 2,
  'the facts are paged', page2.text)
check((await download(devB, S, '?limit=501')).status === 400, 'a page larger than 500 facts is refused with 400')
check((await download(devB, '5e5e5e5e-0000-4000-8000-0000000000ff')).status === 404, 'a system the server does not know is answered 404')
check((await download(devB, '00000000-0000-0000-0000-000000000000')).status === 404, 'the identifier of hosts without a system is not downloadable')
check((await download(devB, 'not%20an%20id')).status === 400, 'a malformed system identifier is refused with 400')
check((await download(null, S)).status === 401, 'a download without a token is refused with 401')
const downloads = await get('mgr', '/api/manager/knowledge/downloads')
const firstDownload = downloads.data?.items?.find((r) => r.system_id === S)
check(downloads.status === 200 && downloads.data.items.filter((r) => r.system_id === S).length === 1 && firstDownload?.device?.name === 'registry-laptop-b' && firstDownload.user?.id === opB.id && firstDownload.system_name === 'Billing' && firstDownload.at,
  'the manager sees the download (first page only): who, which device, which system, when', downloads.text)
check((await get('a', '/api/manager/knowledge/downloads')).data?.total === 0, 'an operator sees only their own downloads')

// ---- revocation ----
check((await lookup(devC, [fp(FP1)])).status === 200, 'before revocation a second device of B may look up')
const revoke = await http('POST', `/api/admin/devices/${devC.deviceId}/revoke`, { jar: adminJar, ip: '10.0.0.1', json: {} })
const afterLookup = await lookup(devC, [fp(FP1)])
const afterDownload = await download(devC, S)
check(revoke.status === 200 && afterLookup.status === 401 && afterLookup.data?.error === 'device_revoked' && afterDownload.status === 401 && afterDownload.data?.error === 'device_revoked',
  'a revoked device is refused on the lookup and the download with 401 device_revoked', `${afterLookup.text} ${afterDownload.text}`)

// ---- B attaches its host, and makes systems that collide ----
seq = 0
const regB = [
  reg('system_adopted', { system_id: S, name: 'Billing', prefix: 'bil', area: 'finance', created_by: 'user-b' }, '2026-12-06T09:01:00.000Z'),
  reg('host_created', { host_id: HB, machine_name: 'web01', address: 'web01.example.test:22', fingerprints: [fp(FP1)] }, '2026-12-06T09:00:00.000Z'),
  reg('host_assigned', { host_id: HB, system_id: S }, '2026-12-06T09:02:00.000Z'),
  // the same prefix as S, and the machine app01 of S3 (same fingerprint and name) placed here too
  reg('system_created', { system_id: S4, name: 'Billing (station B)', prefix: 'bil', area: null, created_by: 'user-b' }, '2026-12-06T09:03:00.000Z'),
  reg('host_created', { host_id: HY, machine_name: 'APP01', address: 'app01.example.test:22', fingerprints: [fp(FP3)] }, '2026-12-06T09:04:00.000Z'),
  reg('host_assigned', { host_id: HY, system_id: S4 }, '2026-12-06T09:05:00.000Z'),
  // a clone: the same key under another machine name, in a system of its own
  reg('system_created', { system_id: S5, name: 'Clones', prefix: 'cln', area: null, created_by: 'user-b' }, '2026-12-06T09:06:00.000Z'),
  reg('host_created', { host_id: HZ, machine_name: 'app99', address: 'app99.example.test:22', fingerprints: [fp(FP3)] }, '2026-12-06T09:07:00.000Z'),
  reg('host_assigned', { host_id: HZ, system_id: S5 }, '2026-12-06T09:08:00.000Z'),
]
const upRegB = await send(devB, 'registry', regB)
check(stored(upRegB), 'station B uploads the adoption, its host and two more systems', upRegB.res.text)
const registry = await get('mgr', '/api/manager/knowledge/registry?limit=200')
const row = (id) => registry.data?.items?.find((r) => r.system_id === id)
check(registry.status === 200 && row(S)?.name === 'Billing' && row(S).adopted === false && row(S).created.by === 'user-a' && row(S).created.device?.name === 'registry-laptop-a' && row(S).hosts.map((h) => h.host_id).sort().join() === [HA, HB].sort().join(),
  'the adoption by B keeps A as the creator of the system and adds B\'s host to it', JSON.stringify(row(S)))
check(row(S)?.collision?.prefix?.join() === S4 && row(S4)?.collision?.prefix?.join() === S && row(S).collision.hosts.length === 0,
  'the same prefix on two systems is flagged on both, with the other identifier; two host records of one machine in one system are not a collision', JSON.stringify([row(S)?.collision, row(S4)?.collision]))
check(row(S3)?.collision === null && row(S3)?.shared?.some((c) => c.host_id === HX && c.other_system_id === S4 && c.other_host_id === HY) && row(S4)?.shared?.some((c) => c.host_id === HY && c.other_system_id === S3 && c.other_host_id === HX),
  'one machine (same fingerprint, same name) placed in two systems by two stations is no collision; each system lists the other as information ("also in"), with both identifiers', JSON.stringify([row(S3), row(S4)?.shared]))
check(row(S5)?.collision === null && !row(S3)?.shared?.some((c) => c.other_system_id === S5), 'a clone (same key, another machine name) is not reported at all', JSON.stringify(row(S5)?.shared))
check(row(S3)?.name === 'Operations', 'a withheld rename and a refused rename leave the name as it was', row(S3)?.name)
const only = await get('mgr', '/api/manager/knowledge/registry?collisions=1&limit=200')
check(only.data?.items?.map((r) => r.system_id).sort().join() === [S, S4].sort().join(), 'the manager can list only the systems with a collision: a prefix used twice, not a machine in two systems', only.text)
const collided = await lookup(devB, [fp(FP3)], 'app01')
check(collided.data?.systems?.length === 3 && collided.data.systems.filter((s) => s.collision).map((s) => s.system_id).join() === S4,
  'a lookup of a machine in two systems answers both and the clone, and flags only the system whose prefix is used twice', collided.text)
const opView = await get('a', '/api/manager/knowledge/registry?limit=200')
check(opView.data?.items?.map((r) => r.system_id).sort().join() === [S, S3].sort().join(), 'an operator sees the systems they created', opView.text)

// ---- clones: the same key under another machine name is marked on both hosts (job-7t6) ----
const dupOf = (items, system, host) => items?.find((r) => r.system_id === system)?.hosts?.find((h) => h.host_id === host)?.duplicate_of
const mgrHX = dupOf(registry.data?.items, S3, HX)
const mgrHZ = dupOf(registry.data?.items, S5, HZ)
check(mgrHX?.length === 1 && mgrHX[0].host_id === HZ && mgrHX[0].machine_name === 'app99' && mgrHX[0].kinds.join() === 'ssh-host-key'
  && mgrHZ?.map((d) => d.host_id).sort().join() === [HX, HY].sort().join() && mgrHZ.every((d) => d.kinds.join() === 'ssh-host-key'),
  'a manager sees each clone marked with the other hosts that share its key under another name; the same machine under the same name (HX and HY) is not a clone', JSON.stringify([mgrHX, mgrHZ]))
check(dupOf(registry.data?.items, S, HA)?.length === 0 && Array.isArray(dupOf(registry.data?.items, S, HA)), 'a host without a clone has an empty duplicate_of')
const opHX = dupOf(opView.data?.items, S3, HX)
check(opHX?.length === 1 && opHX[0].hidden === true && opHX[0].kinds.join() === 'ssh-host-key' && !('host_id' in opHX[0]) && !('machine_name' in opHX[0]) && !opView.text.includes('app99'),
  'an operator who may not read the clone sees it counted but without name or id ({hidden: true})', JSON.stringify(opHX))
// The page of a system (it exists in the knowledge base only for systems with uploaded knowledge: S) carries the field on its host rows.
const sysPage = await get('mgr', `/api/manager/knowledge/systems/${S}`)
check(sysPage.status === 200 && sysPage.data?.hosts?.length > 0 && sysPage.data.hosts.every((h) => Array.isArray(h.duplicate_of) && h.duplicate_of.length === 0),
  'the system page carries duplicate_of on its host rows (empty here: the two records of web01 share a name)', sysPage.text.slice(0, 400))

// ---- one host record in two systems, then taken out of one ----
const regB2 = [reg('host_assigned', { host_id: HB, system_id: S4 }, '2026-12-06T10:00:00.000Z')]
check(stored(await send(devB, 'registry', regB2)), 'station B places its host record in a second system as well (nothing is refused because of the first placement)')
const twice = await get('mgr', '/api/manager/knowledge/registry?limit=200')
const hostRow = (system, host) => twice.data?.items?.find((r) => r.system_id === system)?.hosts?.find((h) => h.host_id === host)
check(hostRow(S, HB)?.system_ids?.join() === [S, S4].join() && hostRow(S4, HB)?.system_ids?.join() === [S, S4].join() && hostRow(S4, HY)?.system_ids?.join() === S4,
  'the registry shows the host under both systems, each with all of its systems (system_ids) in the order they were added', JSON.stringify([hostRow(S, HB), hostRow(S4, HB)]))
const lookedUp = await lookup(devB, [fp(FP1)])
check(lookedUp.data?.systems?.map((s) => s.system_id).sort().join() === [S, S4].sort().join() && lookedUp.data.systems.find((s) => s.system_id === S4)?.hosts.map((h) => h.host_id).join() === HB &&
  lookedUp.data.systems.find((s) => s.system_id === S)?.hosts.map((h) => h.host_id).sort().join() === [HA, HB].sort().join(), 'a lookup lists the host record under each of its systems', lookedUp.text)
const regB3 = [reg('host_unassigned', { host_id: HB, system_id: S4 }, '2026-12-06T10:05:00.000Z')]
check(stored(await send(devB, 'registry', regB3)), 'station B takes the host out of the second system')
const once = await get('mgr', '/api/manager/knowledge/registry?limit=200')
const hostOnce = (system, host) => once.data?.items?.find((r) => r.system_id === system)?.hosts?.find((h) => h.host_id === host)
check(hostOnce(S, HB)?.system_ids?.join() === S && hostOnce(S4, HB) === undefined && hostOnce(S4, HY) !== undefined,
  'an unassign removes only that placement: the host stays in the first system and the other hosts of the second system stay', JSON.stringify([hostOnce(S, HB), hostOnce(S4, HB)]))

// ---- the knowledge endpoints show names ----
const list = await get('mgr', '/api/manager/knowledge/systems?limit=200')
const kbRow = list.data?.items?.find((r) => r.system_id === S)
check(kbRow?.name === 'Billing' && kbRow.prefix === 'bil' && JSON.stringify(kbRow.areas) === '["finance"]' && kbRow.collision === true && kbRow.current_facts === 2,
  'the knowledge list shows the name, prefix and area of a system next to the fields it had', JSON.stringify(kbRow))
const detail = await get('mgr', `/api/manager/knowledge/systems/${S}`)
const dHost = detail.data?.hosts?.find((h) => h.host_id === HA)
check(detail.data?.system?.name === 'Billing' && dHost?.machine_name === 'web01' && dHost.fingerprints[0].value === FP1 && dHost.addresses.length === 2 && dHost.current_facts === 2,
  'the knowledge detail shows the machine name, addresses and fingerprints of a host', JSON.stringify(detail.data?.hosts))

// A newer value of one fact: the host's last-seen time moves, which must reach the lookup's order the same way at intake and in a rebuild.
const upKbA2 = await send(devA, 'kb', [{ seq: 7, at: '2026-12-05T11:10:00Z', system_id: S, kind: 'fact_added', fact_id: F('a4'), host_id: HA, fact: fact(F('a4'), HA, 'net.hostname', 'web01-renamed', '2026-12-05T11:10:00Z') }])
check(stored(upKbA2), 'station A uploads a newer value of one fact', upKbA2.res.text)

// ---- a repeated upload changes nothing ----
const snapshotRoutes = ['/api/manager/knowledge/registry?limit=200', `/api/manager/knowledge/systems/${S}`, '/api/manager/knowledge/systems?limit=200']
const before = await Promise.all(snapshotRoutes.map(async (r) => (await get('mgr', r)).text))
const beforeLookup = (await lookup(devB, [fp(FP1), fp(FP3)])).text
const repeats = []
for (const up of [upRegA, upKbA, upRegB]) {
  const res = await http('POST', '/api/sync/batch', { headers: { authorization: `Bearer ${up.dev.token}` }, json: { v: 1, stream: up.stream, items: up.items } })
  repeats.push(res.status === 200 && res.data.results.every((r) => r.status === 'duplicate' || r.status === 'rejected'))
}
const after = await Promise.all(snapshotRoutes.map(async (r) => (await get('mgr', r)).text))
check(repeats.every(Boolean) && before.every((t, i) => t === after[i]) && (await lookup(devB, [fp(FP1), fp(FP3)])).text === beforeLookup,
  'a repeated upload is answered duplicate and changes no answer', snapshotRoutes.filter((_, i) => before[i] !== after[i]).join())

// ---- a rebuild from sync_item equals the state the intake built ----
execFileSync('npx', ['tsx', 'scripts/rebuild-models.ts'], { env: process.env, stdio: ['ignore', 'ignore', 'inherit'] })
const rebuilt = await Promise.all(snapshotRoutes.map(async (r) => (await get('mgr', r)).text))
const rebuiltLookup = (await lookup(devB, [fp(FP1), fp(FP3)])).text
const firstDiff = [...beforeLookup].findIndex((c, i) => c !== rebuiltLookup[i])
check(before.every((t, i) => t === rebuilt[i]) && rebuiltLookup === beforeLookup,
  'after a rebuild of the models from the stored items every answer is the same', snapshotRoutes.filter((_, i) => before[i] !== rebuilt[i]).join() + (rebuiltLookup === beforeLookup ? '' : ` lookup differs at ${firstDiff}: ${beforeLookup.slice(Math.max(0, firstDiff - 120), firstDiff + 80)} ==> ${rebuiltLookup.slice(Math.max(0, firstDiff - 120), firstDiff + 80)}`))

const orderOf = (text) => JSON.parse(text).systems.find((s) => s.system_id === S)?.hosts.map((h) => h.host_id).join()
check(orderOf(rebuiltLookup) === [HB, HA].join() && orderOf(beforeLookup) === orderOf(rebuiltLookup),
  'the lookup lists the hosts of a system the most recently seen first (HB 2026-12-06 before HA 2026-12-05T11:10), the same after a rebuild', `${orderOf(beforeLookup)} / ${orderOf(rebuiltLookup)}`)

// ---- names behind the references of the rows, the fact history, the registry's knowledge flag ----
const incidentAt = (id, user, at, ref) => ({
  v: 1, kind: 'incident', incident_id: id, id, who: { user, conversation: 'conv-names' }, where: { system: ref.system, host: ref.host, session: 'sess-names' },
  detected_at: at, route: 'tool_result', rule: 'text.secret.password', secret_type: 'password', marker: '[REDACTED:password:1]',
  location: { origin: { kind: 'tool_call', tool: 'tmux_run', call_id: `call-${id}` }, field: 'output', line: 1, offset: 4 },
  reached: { model: 'unknown', host: 'no', disk: 'unknown' }, state: { state: 'open' }, correlation: `fake-correlation-${id}`, occurrences: 1,
})
devA.next.incidents = 1
devB.next.incidents = 1
check(stored(await send(devA, 'incidents', [incidentAt('inc-names-a', 'user-a', '2026-12-08T09:00:00.000Z', { system: S, host: HA })])) && stored(await send(devB, 'incidents', [incidentAt('inc-names-b', 'user-b', '2026-12-08T09:30:00.000Z', { system: S3, host: HX })])),
  'both stations upload an incident about the same system and host')
const namedMgr = (await get('mgr', '/api/manager/incidents?conversation=conv-names&sort=detected_at&order=asc')).data?.items
const namedA = (await get('a', '/api/manager/incidents?conversation=conv-names')).data?.items
const namedB = (await get('b', '/api/manager/incidents?conversation=conv-names')).data?.items
check(namedMgr?.length === 2 && namedMgr[0].system === S && namedMgr[0].system_name === 'Billing' && namedMgr[0].host === HA && namedMgr[0].host_name === 'web01' && namedMgr[1].system === S3 && namedMgr[1].system_name === 'Operations' && namedMgr[1].host_name === 'app01', 'a manager sees the registry names next to the system and host references of incident rows', JSON.stringify(namedMgr?.[0]))
check(namedA?.length === 1 && namedA[0].system_name === 'Billing' && namedA[0].host_name === 'web01', 'an operator who made the system and has facts of the host sees their names', JSON.stringify(namedA))
check(namedB?.length === 1 && namedB[0].system === S3 && namedB[0].system_name === null && namedB[0].host === HX && namedB[0].host_name === null, 'an operator who may not read the system gets no name: the row keeps the identifiers', JSON.stringify(namedB))
const namedOne = await get('mgr', `/api/manager/incidents/${devA.deviceId}/inc-names-a`)
check(namedOne.data?.incident?.system_name === 'Billing' && namedOne.data.incident.host_name === 'web01', 'the incident detail carries the names too', namedOne.text)
// A `to` given as a date alone includes that whole day.
const days = async (query) => (await get('mgr', `/api/manager/incidents?conversation=conv-names&${query}`)).data?.total
check((await days('to=2026-12-08')) === 2 && (await days('to=2026-12-07')) === 0 && (await days('from=2026-12-08&to=2026-12-08')) === 2 && (await days('to=2026-12-08T09:10:00Z')) === 1,
  'a date alone as `to` includes the whole day; a date-time keeps its exact time')

const hist = (await get('mgr', `/api/manager/knowledge/systems/${S}/facts?history=1&key=net.hostname&sort=collected_at&order=desc`)).data
const cur = (await get('mgr', `/api/manager/knowledge/systems/${S}/facts?key=net.hostname`)).data
check(hist?.items?.length === 2 && hist.items[0].fact_id === F('a4') && hist.items[0].current === true && hist.items[1].fact_id === F('a2') && hist.items[1].current === false && hist.items.every((f) => f.host_name === 'web01'),
  'the fact history marks the current version and carries the host name', JSON.stringify(hist?.items?.map((f) => [f.fact_id.slice(-2), f.current, f.host_name])))
check(cur?.items?.length === 1 && cur.items[0].fact_id === F('a4') && cur.items[0].current === true, 'the list of current facts marks every row current', JSON.stringify(cur?.items))
const regNow = await get('mgr', '/api/manager/knowledge/registry?limit=200')
const regRow = (id) => regNow.data?.items?.find((r) => r.system_id === id)
check(regRow(S)?.knowledge === true && regRow(S4)?.knowledge === false, 'a registry row says whether knowledge exists for the system', JSON.stringify([regRow(S)?.knowledge, regRow(S4)?.knowledge]))
const regOpB = (await get('b', '/api/manager/knowledge/registry?limit=200')).data?.items
check(regOpB?.length > 0 && regOpB.filter((r) => r.knowledge).map((r) => r.system_id).join() === S, 'an operator is told there is knowledge only where they may read it (the system they adopted and downloaded, not the ones that have none)', JSON.stringify(regOpB?.map((r) => [r.system_id.slice(-2), r.knowledge])))
const byName = async (q) => (await get('mgr', `/api/manager/knowledge/systems?q=${q}`)).data?.items?.map((r) => r.system_id).join()
check((await byName('billing')) === S && (await byName('BIL')) === S, 'the system search matches the name and the prefix, not only the identifier', `${await byName('billing')} ${await byName('BIL')}`)

// ---- a deleted system: station B names it, then deletes it; a core that still has it uploads again ----
const devE = await enrol('registry-laptop-e', opB) // a core that still has the system (devC was revoked above)
const SD = '5e5e5e5e-0000-4000-8000-0000000000d1'
const SN = '5e5e5e5e-0000-4000-8000-0000000000d2'
const HD = 'd0d0d0d0-0000-4000-8000-0000000000d1'
const FPD = 'SHA256:ZmFrZWZpbmdlcnByaW50LWRlbGV0ZWQtc3lzdGVtLTAx'
const noteOf = (system, id, text) => ({ at: '2026-12-15T10:05:00Z', system_id: system, kind: 'note_added', document_id: `system:${system}`, note_id: id, note: { id, document_id: `system:${system}`, kind: 'observation', text, basis: 'fake', author: 'user-b', created_at: '2026-12-15T10:05:00Z', refs: [] } })
check(stored(await send(devB, 'registry', [
  reg('system_created', { system_id: SD, name: 'Short lived', prefix: 'sl', area: null, created_by: 'user-b' }, '2026-12-15T10:00:00.000Z'),
  reg('host_created', { host_id: HD, machine_name: 'tmp01', address: 'tmp01.example.test:22', fingerprints: [fp(FPD)] }, '2026-12-15T10:01:00.000Z'),
  reg('host_assigned', { host_id: HD, system_id: SD }, '2026-12-15T10:02:00.000Z'),
])) && stored(await send(devB, 'kb', [{ seq: 100, ...noteOf(SD, F('d1'), 'short lived note') }])), 'station B uploads a system with a host and a note')
const listsSd = async () => (await get('mgr', '/api/manager/knowledge/registry?limit=200')).data?.items?.some((r) => r.system_id === SD)
check((await listsSd()) === true && (await download(devA, SD)).status === 200 && (await lookup(devA, [fp(FPD)])).data?.systems?.some((x) => x.system_id === SD), 'before its deletion the system is listed, can be downloaded and is found by the lookup')
check(stored(await send(devB, 'registry', [
  reg('host_unassigned', { host_id: HD, system_id: SD }, '2026-12-15T11:00:00.000Z'),
  reg('system_deleted', { system_id: SD, deleted_by: 'user-b' }, '2026-12-15T11:00:01.000Z'),
])), 'station B deletes the system (the host leaves it, then the deletion)')
const gonePages = async () => ({
  listed: await listsSd(),
  page: (await get('mgr', `/api/manager/knowledge/systems/${SD}`)).status,
  knowledge: (await get('mgr', '/api/manager/knowledge/systems?limit=200')).data?.items?.some((r) => r.system_id === SD),
  download: (await download(devA, SD)).status,
  lookup: (await lookup(devA, [fp(FPD)])).data?.systems?.some((x) => x.system_id === SD),
  host: (await get('mgr', '/api/manager/knowledge/registry?limit=200')).text.includes(HD),
})
const afterDelete = await gonePages()
check(afterDelete.listed === false && afterDelete.page === 404 && afterDelete.knowledge === false && afterDelete.download === 410 && afterDelete.lookup === false, 'a deleted system is not listed, its page is 404, its download says that it was deleted (410) and the lookup does not find it', JSON.stringify(afterDelete))
// A core that still has the system uploads its old items and a note, and another system takes the prefix.
check(stored(await send(devE, 'registry', [
  reg('system_created', { system_id: SD, name: 'Short lived', prefix: 'sl', area: null, created_by: 'user-c' }, '2026-12-15T12:00:00.000Z'),
  reg('host_assigned', { host_id: HD, system_id: SD }, '2026-12-15T12:00:01.000Z'),
  reg('system_created', { system_id: SN, name: 'Short lived again', prefix: 'sl', area: null, created_by: 'user-c' }, '2026-12-15T12:01:00.000Z'),
])) && stored(await send(devE, 'kb', [{ seq: 101, ...noteOf(SD, F('d2'), 'stale note')}, { seq: 102, ...noteOf(SN, F('d3'), 'note of the new system') }])), 'a core that still has the system uploads its items again: they are stored, the stream has no gaps')
const afterStale = await gonePages()
check(JSON.stringify(afterStale) === JSON.stringify(afterDelete), 'a stale re-upload does not bring the deleted system back', JSON.stringify(afterStale))
const sn = (await get('mgr', '/api/manager/knowledge/registry?limit=200')).data?.items?.find((r) => r.system_id === SN)
check(sn?.name === 'Short lived again' && !sn.collision, 'a new system may take the prefix of the deleted one, without a collision', JSON.stringify(sn))
const itemsOfSd = (await http('GET', `/api/sync/items?stream=kb&device=${devB.deviceId}&limit=200`, { jar: jars.mgr })).text + (await http('GET', `/api/sync/items?stream=kb&device=${devE.deviceId}&limit=200`, { jar: jars.mgr })).text
check(!itemsOfSd.includes('short lived note') && !itemsOfSd.includes('stale note') && itemsOfSd.includes('note of the new system'), 'the stored items of the deleted system are emptied, those of the new one are not', itemsOfSd.slice(0, 300))
execFileSync('npx', ['tsx', 'scripts/rebuild-models.ts'], { env: process.env, stdio: ['ignore', 'ignore', 'inherit'] })
check(JSON.stringify(await gonePages()) === JSON.stringify(afterDelete), 'after a rebuild of the models the deleted system is still gone')
// The host that left it is deleted too, and station E still says something about the record.
check(stored(await send(devB, 'registry', [reg('host_deleted', { host_id: HD, deleted_by: 'user-b' }, '2026-12-15T13:00:00.000Z')])) &&
  stored(await send(devE, 'registry', [reg('host_assigned', { host_id: HD, system_id: SN }, '2026-12-15T14:00:00.000Z')])), 'station B deletes the host record; a later item about it is stored')
const afterHost = await download(devA, SN)
check(afterHost.status === 200 && !afterHost.text.includes(HD) && (await lookup(devA, [fp(FPD)])).data?.systems?.length === 0, 'the deleted host record is in no system and no lookup finds its key', JSON.stringify(afterHost.data?.hosts))

// ---- clusters and cloud accounts: the recorded items of the application, through the endpoints their pages read (job-iwj4.12) ----
const recorded = JSON.parse(readFileSync(new URL('./fixtures/cluster-items.json', import.meta.url), 'utf8'))
const { cluster: CLUSTER, account: ACCOUNT, machine: MACHINE, shop: SHOP, billing: BILLING } = recorded.roles
const opT = await createUser(adminJar, 'op-targets@example.invalid', ['operator'])
jars.t = await signIn(opT.email, USER_PASSWORD, opT.secret)
const devT = await enrol('registry-laptop-targets', opT)
const placedFact = (id, host, key, value) => ({ at: '2026-12-16T10:05:00.000Z', system_id: SHOP, kind: 'fact_added', fact_id: id, host_id: host, fact: { id, host_id: host, key, value, collector: 'k8s.workloads', command: 'kubectl get deployments', collected_at: '2026-12-16T10:05:00.000Z', confidence: 'read' } })
check(stored(await send(devT, 'registry', recorded.registry)) && stored(await send(devT, 'kb', [...recorded.kb, placedFact('f01d0000-0000-4000-8000-0000000002f1', CLUSTER, 'ns[shop].workload[deploy/web].owner', 'argocd:shop'), placedFact('f01d0000-0000-4000-8000-0000000002f2', MACHINE, 'net.hostname', 'web01')].map((item, i) => ({ ...item, seq: i + 1 })))),
  'a station uploads the recorded items of clusters and accounts')
const recordsOf = async (who, query) => (await get(who, `/api/manager/knowledge/records?${query}`)).data?.items?.map((r) => r.host_id)
check((await recordsOf('mgr', `kind=cluster&provider=aws&system=${SHOP}`))?.join() === CLUSTER && (await recordsOf('mgr', `kind=cloud_account&system=${SHOP}`))?.join() === ACCOUNT && (await recordsOf('mgr', `system=${SHOP}&limit=200`))?.includes(MACHINE) === false,
  'the list of clusters and accounts filters by kind, provider and system, and holds no machine')
const prod = (await get('mgr', `/api/manager/knowledge/records/${CLUSTER}`)).data
check(prod?.about?.version === '1.37' && prod.ways?.length === 1 && prod.ways[0].binding?.state === 'ok' && prod.hidden_ways === 0 && prod.placements.length === 2 && prod.production.confirmed === true, 'the page of a cluster has what it is, its systems, the mark and the cores that reach it', JSON.stringify(prod)?.slice(0, 600))
const shopRow = (await get('mgr', '/api/manager/knowledge/systems?q=Example%20shop')).data?.items?.find((r) => r.system_id === SHOP)
check(shopRow?.hosts === 1 && shopRow.records >= 1, 'the list of systems counts the machine among the hosts and the clusters and accounts apart', JSON.stringify(shopRow))
const shopDetail = (await get('mgr', `/api/manager/knowledge/systems/${SHOP}`)).data
check(shopDetail?.hosts?.find((h) => h.host_id === CLUSTER)?.kind === 'cluster' && shopDetail.hosts.find((h) => h.host_id === MACHINE)?.kind === 'host', 'the page of a system is told which of its records are machines')
check((await get('b', `/api/manager/knowledge/records/${CLUSTER}`)).status === 404, 'an operator who may read none of its systems does not learn that the cluster exists')
check((await get('t', `/api/manager/knowledge/records/${CLUSTER}`)).data?.placements?.some((p) => p.system_id === BILLING), 'the operator who placed it reads it')

// ---- workspaces: two devices change one tree, a device downloads it, the lists are filtered by it ----
{
  const WA = 'ee0e0e0e-0000-4000-8000-0000000000a1'
  const WB = 'ee0e0e0e-0000-4000-8000-0000000000a2'
  const WC = 'ee0e0e0e-0000-4000-8000-0000000000a3'
  const SW = 'ee0e0e0e-0000-4000-8000-0000000000b1'
  const SW_OTHER = 'ee0e0e0e-0000-4000-8000-0000000000b2'
  const opW1 = await createUser(adminJar, 'op-w1-registry@example.invalid', ['operator'])
  const opW2 = await createUser(adminJar, 'op-w2-registry@example.invalid', ['operator'])
  jars.w2 = await signIn(opW2.email, USER_PASSWORD, opW2.secret)
  const devW1 = await enrol('registry-laptop-w1', opW1)
  const devW2 = await enrol('registry-laptop-w2', opW2)
  // A workspace item carries its identifier in `workspace_id` and, for a server that predates workspaces, in `system_id` too.
  const wsItem = (kind, body, at) => reg(kind, { ...(kind.startsWith('workspace_') ? { system_id: body.workspace_id } : {}), ...body }, at)
  check((await http('GET', '/api/sync/registry/workspaces')).status === 401 && (await http('GET', '/api/sync/registry/workspaces', { headers: { authorization: 'Bearer not-a-token' } })).status === 401, 'the workspace download needs a device token, like the other sync routes')
  check(stored(await send(devW1, 'registry', [
    reg('system_created', { system_id: SW, name: 'Workspace shop', prefix: 'wsp', area: null, created_by: 'user-w1' }, '2026-12-16T09:00:00.000Z'),
    reg('system_created', { system_id: SW_OTHER, name: 'Outside shop', prefix: 'wso', area: null, created_by: 'user-w1' }, '2026-12-16T09:00:01.000Z'),
    wsItem('workspace_created', { workspace_id: WA, name: 'Client X', parent_id: null, created_by: 'user-w1' }, '2026-12-16T10:00:00.000Z'),
    wsItem('workspace_created', { workspace_id: WB, name: 'Production', parent_id: WA, created_by: 'user-w1' }, '2026-12-16T10:01:00.000Z'),
    reg('system_workspace_set', { system_id: SW, workspace_id: WB }, '2026-12-16T10:02:00.000Z'),
  ])) && stored(await send(devW2, 'registry', [
    // another device renames and moves; WC is created and deleted into WA; the second system is put into WC (a deleted workspace)
    wsItem('workspace_renamed', { workspace_id: WB, name: 'Production (EU)' }, '2026-12-16T10:10:00.000Z'),
    wsItem('workspace_created', { workspace_id: WC, name: 'Tests', parent_id: WA, created_by: 'user-w2' }, '2026-12-16T10:11:00.000Z'),
    reg('system_workspace_set', { system_id: SW_OTHER, workspace_id: WC }, '2026-12-16T10:12:00.000Z'),
    wsItem('workspace_deleted', { workspace_id: WC, moved_to: WA, deleted_by: 'user-w2' }, '2026-12-16T10:13:00.000Z'),
  ])), 'two stations upload workspace items: creations, a rename, a deletion and the workspace of two systems')
  const down = await device(devW1, 'GET', '/api/sync/registry/workspaces')
  const mine = down.data?.workspaces?.filter((w) => [WA, WB, WC].includes(w.workspace_id))
  check(down.status === 200 && down.data?.v === 1 && mine?.map((w) => w.workspace_id).sort().join() === [WA, WB].join() && mine.find((w) => w.workspace_id === WB)?.name === 'Production (EU)' && mine.find((w) => w.workspace_id === WB)?.parent_id === WA,
    'any device downloads the live workspaces with the later rename of the other station', JSON.stringify(down.data))
  check(down.data?.deleted?.some((d) => d.workspace_id === WC && d.moved_to === WA && d.deleted_at === '2026-12-16T10:13:00.000Z') && down.data?.systems?.some((s) => s.system_id === SW && s.workspace_id === WB && s.at === '2026-12-16T10:02:00.000Z') && down.data?.systems?.some((s) => s.system_id === SW_OTHER && s.workspace_id === WC),
    'with the tombstones and the workspace of each system as written', JSON.stringify(down.data))
  // An agent was started in WB (the audit record `agent_launch_workspace`); what it did later is found through its conversation.
  const launch = sealAudit({ v: 1, seq: 1, prev: sha(`partnerit-audit-genesis-v1:${devW1.deviceId}`), ts: '2026-12-16T11:00:00.000Z', device: devW1.deviceId, user: 'user-w1', conversation: 'conv-ws-1', kind: 'agent_launch_workspace', data: { workspace: WB, name: 'Production (EU)' } })
  const call = sealAudit({ v: 1, seq: 2, prev: launch.hash, ts: '2026-12-16T11:01:00.000Z', device: devW1.deviceId, user: 'user-w1', conversation: 'conv-ws-1', kind: 'tool_call_finished', data: { tool: 'kb_system', outcome: { status: 'ok' } } })
  devW1.next.audit = 1
  check(stored(await send(devW1, 'audit', [launch, call])), 'a station uploads the record of an agent started in a workspace and a call of that agent')
  const byWorkspace = async (id) => (await get('mgr', `/api/manager/audit?workspace=${id}&conversation=conv-ws-1&limit=200`)).data?.items?.map((r) => r.kind).sort().join()
  check(await byWorkspace(WB) === 'agent_launch_workspace,tool_call_finished' && await byWorkspace(WA) === 'agent_launch_workspace,tool_call_finished' && !(await byWorkspace(WC)), 'the audit of a workspace holds the records of the conversations started in it or below it', await byWorkspace(WB))
  const treeOf = (who) => get(who, '/api/manager/knowledge/workspaces')
  const tree = await treeOf('w2')
  check(tree.status === 200 && tree.data?.items?.find((w) => w.workspace_id === WB)?.path?.join('/') === 'Client X/Production (EU)' && !tree.data.items.some((w) => w.workspace_id === WC), 'every signed-in role reads the tree for the filter, with paths, without the deleted workspace', JSON.stringify(tree.data))
  const names = (await get('mgr', `/api/manager/knowledge/registry?workspace=${WA}&limit=200`)).data?.items?.filter((i) => [SW, SW_OTHER].includes(i.system_id))
  check(names?.length === 2 && names.find((i) => i.system_id === SW)?.workspace === WB && names.find((i) => i.system_id === SW_OTHER)?.workspace === WA, 'the registry list of a workspace holds the systems below it and those put into a deleted one, which show the workspace above it', JSON.stringify(names))
  check((await get('mgr', `/api/manager/knowledge/registry?workspace=${WB}&limit=200`)).data?.items?.filter((i) => [SW, SW_OTHER].includes(i.system_id)).map((i) => i.system_id).join() === SW, 'a sub-workspace holds only its own systems')
  check((await get('mgr', '/api/manager/knowledge/registry?workspace=ee0e0e0e-0000-4000-8000-0000000000ff')).data?.total === 0 && (await get('mgr', '/api/manager/audit?workspace=ee0e0e0e-0000-4000-8000-0000000000ff')).data?.total === 0, 'an unknown workspace selects nothing, it does not mean everything')
  for (const path of ['/api/manager/audit', '/api/manager/incidents', '/api/manager/incidents/summary', '/api/manager/issues', '/api/manager/knowledge/systems']) {
    const filtered = await get('mgr', `${path}?workspace=${WA}`)
    check(filtered.status === 200, `${path} takes the workspace filter`, filtered.text)
  }
  check((await get('mgr', `/api/manager/knowledge/registry?workspace=${WA}&workspace=${WB}`)).status === 400, 'the workspace is given once')
  execFileSync('npx', ['tsx', 'scripts/rebuild-models.ts'], { env: process.env, stdio: ['ignore', 'ignore', 'inherit'] })
  const again = await device(devW2, 'GET', '/api/sync/registry/workspaces')
  check(JSON.stringify(again.data) === JSON.stringify(down.data), 'after a rebuild of the models the download is the same')
}

// ---- nothing secret-shaped in any answer ----
const all = answers.join('\n')
check(!all.includes(BEARER) && !all.includes('Rg7qRg7q') && !/Bearer\s+[A-Za-z0-9._~+/=-]{20,}/.test(all) && !/eyJ[A-Za-z0-9_-]{8,}\.eyJ/.test(all) && !/PRIVATE KEY/.test(all),
  `none of the ${answers.length} answers holds a refused payload or secret-shaped text`)

process.exit(fails > 0 ? 1 : 0)
