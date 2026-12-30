// Unit checks of the access entries (how a host is reached: facts of the key family `access.<protocol>[<id>].<field>`):
//  - the check of one fact (server/lib/models/access.ts, a port of crates/kb/src/access.rs): a malformed key, a field the writer
//    may not write, a secret and a bad value are refused, a URL is reduced;
//  - the fold against the test database: the person's fact and an agent's fact of the SAME key are two rows (kb_agent_fact has a slot
//    for the person), a connection fact and a configuration fact are collected facts, an invalid access fact is ignored, and the rows
//    do not depend on the order or the cut of the batches;
//  - the read side: the manager's list of access entries (listAccess) puts the person first, then the collected fact, then the
//    agent, marks a conflict and an outdated entry and hides a retired one; the manager's fact list shows the person's fact beside
//    the collector's; the download of a system (`describe`) carries the person's and the agent's fact of one key as two rows;
//  - the forwards of a web panel from the person, an agent and a connection, their invalid forms, and items uploaded before the
//    server knew them, which a rebuild at the upgrade makes visible.
// Every run happens in a transaction that is rolled back. Run by tests/e2e.sh as `npx tsx tests/access-unit.ts` (DATABASE_URL set);
// one PASS/FAIL line per assertion.
import { inArray } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { ensureModelsReport, MODELS_VERSION } from '../server/lib/models/rebuild'
import { checkAccessFact, groupAccess, parseAccessKey, reduceUrl, type AccessWriter } from '../server/lib/models/access'
import { listAccess, listFacts } from '../server/lib/manager/knowledge'
import type { Scope } from '../server/lib/manager/common'
import type { ModelItem } from '../server/lib/models/util'
import { describe } from '../server/lib/registry'
import type { Db } from '../server/lib/db'
import { kbAgentFact, kbFact, readModelState, registryHost, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}

// ---- the check of one fact (no database)
const ok = (key: string, value: unknown, writer: AccessWriter, expected: unknown, message: string) =>
  check(JSON.stringify(checkAccessFact(key, value, writer)) === JSON.stringify(expected), message, JSON.stringify(checkAccessFact(key, value, writer)))
const refused = (key: string, value: unknown, writer: AccessWriter, message: string) =>
  check(checkAccessFact(key, value, writer) === null, message, JSON.stringify(checkAccessFact(key, value, writer)))

check(JSON.stringify(parseAccessKey('access.ssh[2222].port')) === JSON.stringify({ protocol: 'ssh', id: '2222', field: 'port' }), 'a key of the family splits into protocol, id and field')
check(
  parseAccessKey('access.ssh.port') === null && parseAccessKey('access.SSH[1].port') === null && parseAccessKey('access.ssh[A].port') === null && parseAccessKey('access.ssh[1].colour') === null
    && parseAccessKey(`access.ssh[${'a'.repeat(33)}].port`) === null && parseAccessKey('net.hostname') === null,
  'a key without the shape, with a protocol that is not a channel name, an id that is not valid or an unknown field does not parse',
)
ok('access.ssh[2222].port', '2222', 'person', 2222, 'a port given as text is stored as an integer')
ok('access.ssh[22].port', 22, 'configuration', 22, 'a collector that read the configuration writes a port')
refused('access.ssh[22].port', 70000, 'agent', 'a port above 65535 is refused')
refused('access.web[x].port', 443, 'agent', 'a web entry has a url, not a port')
refused('access.ssh[22].url', 'https://h/', 'agent', 'only a web entry has a url')
refused('access.ssh[22].retired', true, 'agent', 'an agent cannot retire an entry')
refused('access.ssh[22].retired', true, 'connection', 'a connection cannot retire an entry')
refused('access.ssh[22].retired', true, 'configuration', 'a collector cannot retire an entry')
ok('access.ssh[22].retired', 'true', 'person', true, 'the person retires an entry')
refused('access.ssh[22].reached_from', ['ann@jump'], 'person', 'only a connection writes reached_from')
ok('access.ssh[22].reached_from', ['ann@jump (a1)'], 'connection', ['ann@jump (a1)'], 'a connection writes the cores it came from')
refused('access.ssh[22].account', 'root:hunter2', 'agent', 'a password in the account is refused')
refused('access.ssh[22].account', 'x'.repeat(65), 'agent', 'an account longer than 64 characters is refused')
ok('access.ssh[22].account', 'deploy', 'agent', 'deploy', 'an account name passes')
refused('access.web[panel].product', 'key -----BEGIN RSA PRIVATE KEY----- abc', 'person', 'a private key in a text is refused')
ok('access.web[panel].url', 'HTTPS://admin:pw@Host.example:8443/ui/?token=abc#frag', 'person', 'https://host.example:8443/ui', 'a URL is reduced: no user information, query or fragment, lowercase scheme and host')
check(reduceUrl('ftp://host/') === null && reduceUrl('https://host:abc/') === null && reduceUrl('https://exa mple/') === null, 'a URL of another scheme, with a port that is no number or with a space is refused')
ok('access.vnc[5903].display', 3, 'person', 3, 'a VNC display is an integer')
ok('access.vnc[x].via', 'jump@gw.example:22', 'person', 'jump@gw.example:22', 'the SSH end of a VNC tunnel is account@host:port')
refused('access.vnc[x].via', 'jump@gw.example', 'person', 'the SSH end of a tunnel needs a port')
ok('access.rdp[3389].domain', 'CORP', 'person', 'CORP', 'an RDP entry has a domain')
refused('access.ssh[22].domain', 'CORP', 'person', 'only an RDP entry has a domain')
ok('access.ssh[22].address', '[::1]', 'person', '::1', 'an IPv6 address loses its brackets')
refused('access.ssh[22].address', 'host name', 'person', 'an address with a space is refused')
// A field the person emptied (`kb_access_set` with null): an empty text, which only the person may write.
ok('access.ssh[22].account', '', 'person', '', 'the person empties a field')
ok('access.web[x].via', '', 'person', '', 'the person makes a panel direct')
ok('access.ssh[22].port', '', 'person', '', 'the person empties a port')
refused('access.ssh[22].account', '', 'agent', 'an agent empties nothing')
refused('access.ssh[22].account', '', 'connection', 'a connection empties nothing')
refused('access.ssh[22].address', '', 'person', 'the address is needed')
refused('access.web[x].url', '', 'person', 'the url is needed')
refused('access.ssh[22].domain', '', 'person', 'a field the protocol has not is not emptied either')
ok('access.serial[x].ready_lines', 'false', 'person', false, 'a serial entry keeps the ready lines off')
refused('access.ssh[22].ready_lines', false, 'person', 'only a serial entry has ready lines')
const said = (key: string, value: unknown, kind: 'person' | 'connection', factId: string) => ({ key, value, kind, at: new Date('2026-12-14T09:00:00Z'), basis: 'fake', confidence: kind === 'connection' ? 'read' : null, factId, author: null, goneAt: null })
const emptied = groupAccess([said('access.ssh[22].port', 22, 'connection', 'c1'), said('access.ssh[22].port', '', 'person', 'p1'), said('access.ssh[22].account', 'root', 'connection', 'c2'), said('access.ssh[22].account', '', 'person', 'p2'), said('access.ssh[22].address', 'web01', 'connection', 'c3')])[0]!
check(emptied.account === null && emptied.port === null && !emptied.conflict && !emptied.needs_confirmation && emptied.winner === 'connection', 'an emptied field wins as no value, without a conflict', JSON.stringify(emptied))
// An entry whose route alone rests on an agent waits for the person, as in the application.
const input = (key: string, value: unknown, kind: 'person' | 'agent', factId: string) => ({ key, value, kind, at: new Date('2026-12-14T09:00:00Z'), basis: 'fake', confidence: null, factId, author: null, goneAt: null })
const routed = groupAccess([input('access.ssh[22].port', 22, 'person', 'p1'), input('access.ssh[22].via', 'jump@gw.example:22', 'agent', 'a1')])[0]
check(routed?.needs_confirmation === true, 'an entry whose route an agent wrote is marked as waiting for a confirmation', JSON.stringify(routed))

// ---- the fold and the read side (test database)
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SA = 'ac010000-0000-4000-8000-000000000001'
const HA = 'ac010000-0000-4000-8000-0000000000a1'
const fid = (n: number) => `ac010000-0000-4000-8000-0000000000${n.toString(16).padStart(2, '0')}`

interface Draft { device: string; kind: string; payload: Record<string, unknown> }
const DEVICE = 'dev-ac-a'
const agentFact = (n: number, key: string, value: unknown, at: string, extra: Record<string, unknown> = {}): Draft => ({
  device: DEVICE,
  kind: 'agent_fact_added',
  payload: {
    seq: n, at, system_id: SA, fact_id: fid(n), host_id: HA,
    fact: { id: fid(n), host_id: HA, subject: 'other', key, value, basis: 'read from the panel on the host', protocol: 'ssh', session: 'ai-web01', author: 'claude:conv-1', recorded_at: at, ...extra },
  },
})
const person = (n: number, key: string, value: unknown, at: string): Draft => agentFact(n, key, value, at, { author: 'user:user-of-dev-ac-a', protocol: 'other', session: null, basis: 'entered in the Systems view' })
const collected = (n: number, key: string, value: unknown, at: string, collector: string): Draft => ({
  device: DEVICE,
  kind: 'fact_added',
  payload: { seq: n, at, system_id: SA, fact_id: fid(n), host_id: HA, fact: { id: fid(n), host_id: HA, key, value, collector, command: `read ${key}`, collected_at: at, confidence: 'read' } },
})
const gone = (n: number, factId: string, at: string): Draft => ({ device: DEVICE, kind: 'fact_gone', payload: { seq: n, at, system_id: SA, fact_id: factId, host_id: HA, key: 'x', collector: 'linux.access', gone_at: at } })

const drafts: Draft[] = [
  // The same key from the person (earlier), an agent (later) and a connection: three sources.
  person(0, 'access.ssh[2222].port', 2222, '2026-12-12T09:00:00Z'),
  agentFact(1, 'access.ssh[2222].port', 2200, '2026-12-12T10:00:00Z'),
  collected(2, 'access.ssh[2222].port', 2222, '2026-12-12T11:00:00Z', 'connection.ssh'),
  person(3, 'access.ssh[2222].label', 'management VLAN', '2026-12-12T09:00:00Z'),
  collected(4, 'access.ssh[2222].account', 'deploy', '2026-12-12T11:00:00Z', 'connection.ssh'),
  collected(5, 'access.ssh[2222].reached_from', ['ann@jump (a1)'], '2026-12-12T11:00:00Z', 'connection.ssh'),
  collected(6, 'access.ssh[2222].last_used', '2026-12-12', '2026-12-12T11:00:00Z', 'connection.ssh'),
  // A panel the host's configuration names, which a later run no longer finds, and an agent's suggestion for it (its query is cut).
  collected(7, 'access.web[cockpit].url', 'http://web01:9090/', '2026-12-12T08:00:00Z', 'linux.access'),
  gone(8, fid(7), '2026-12-12T12:00:00Z'),
  agentFact(9, 'access.web[cockpit].url', 'https://web01:9090/panel?token=abc', '2026-12-12T10:00:00Z', { protocol: 'web' }),
  // An entry the person retired.
  person(10, 'access.ssh[2201].port', 2201, '2026-12-12T09:00:00Z'),
  person(11, 'access.ssh[2201].retired', true, '2026-12-12T09:30:00Z'),
  // Not valid: a field an agent may not write, a key without the shape, a port out of range, a connection that retires, a URL with a secret.
  agentFact(12, 'access.ssh[2222].retired', true, '2026-12-12T10:00:00Z'),
  agentFact(13, 'access.ssh.port', 22, '2026-12-12T10:00:00Z'),
  agentFact(14, 'access.rdp[3389].port', 99999, '2026-12-12T10:00:00Z'),
  collected(15, 'access.ssh[22].retired', true, '2026-12-12T11:00:00Z', 'connection.ssh'),
  agentFact(16, 'access.ssh[22].account', 'root password hunter2 -----BEGIN RSA PRIVATE KEY-----', '2026-12-12T10:00:00Z'),
  // An agent's fact that is not about access: the same as before the family existed.
  agentFact(17, 'svc[nginx].role', 'web server', '2026-12-12T10:00:00Z'),
]

class Rollback extends Error {}
async function inRollback<T>(fn: (tx: any) => Promise<T>): Promise<T> {
  let out: T | undefined
  try {
    await db.transaction(async (tx) => {
      out = await fn(tx)
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
  return out!
}

const counters = new Map<string, number>()
async function store(tx: any, list: Draft[]): Promise<ModelItem[]> {
  const out: ModelItem[] = []
  for (const d of list) {
    const key = `${d.device}/kb`
    const number = (counters.get(key) ?? 0) + 1
    counters.set(key, number)
    const [row] = await tx.insert(syncItem).values({
      deviceId: d.device, userId: `user-of-${d.device}`, stream: 'kb', number, sha256: 'c'.repeat(64), kind: d.kind, subject: String(d.payload.host_id), payload: { kind: d.kind, ...d.payload },
    }).returning()
    out.push(row as ModelItem)
  }
  return out
}

const manager = (tx: any): Scope => ({ db: tx, userId: 'user-of-manager', all: true })

async function run(cut: (items: ModelItem[]) => ModelItem[][]) {
  return inRollback(async (tx) => {
    for (const batch of cut(await store(tx, drafts))) await applyItems(tx, batch)
    const agentRows = await tx.select().from(kbAgentFact).where(inArray(kbAgentFact.hostId, [HA])).orderBy(kbAgentFact.key, kbAgentFact.person)
    const factRows = await tx.select().from(kbFact).where(inArray(kbFact.hostId, [HA])).orderBy(kbFact.key)
    // the ids of items differ between runs: compare what the fold decided
    const strip = (rows: any[]) => JSON.stringify(rows.map(({ itemId: _item, ...row }: any) => row))
    const access = await listAccess(manager(tx), SA, {})
    const withRetired = await listAccess(manager(tx), SA, { include_retired: '1' })
    const mine = await listAccess({ db: tx, userId: 'user-of-nobody', all: false }, SA, {}).then((r) => r.hosts.length, () => -1)
    const facts = await listFacts(manager(tx), SA, { prefix: 'access.' })
    // The download of a system: what a core on another computer merges.
    const old = new Date('2026-12-01T00:00:00Z')
    await tx.insert(registrySystem).values({ systemId: SA, name: 'Billing', nameRank: 1, nameAt: old, nameItem: 1, prefix: 'bil', createdRank: 1, createdAt: old, createdItem: 1, firstSeenAt: old, lastSeenAt: old })
    await tx.insert(registryHost).values({ hostId: HA, machineName: 'web01', nameAt: old, nameItem: 1, firstSeenAt: old, lastSeenAt: old, lastSeenItem: 1, lastSeenUserId: 'user-of-old', lastSeenDeviceId: 'dev-old' })
    const downloaded = await describe(tx as unknown as Db, { userId: 'user-of-manager', deviceId: 'dev-ac-manager' }, SA, {})
    return { agentRows, factRows, decided: strip(agentRows) + strip(factRows), access, withRetired, mine, facts, downloaded, listedText: JSON.stringify([access, withRetired, facts]) }
  })
}

const forward = await run((items) => [items])
const orders: Array<[string, (items: ModelItem[]) => ModelItem[][]]> = [
  ['every item reversed', (items) => [[...items].reverse()]],
  ['one item per batch', (items) => items.map((i) => [i])],
  ['one item per batch, reversed', (items) => [...items].reverse().map((i) => [i])],
]
for (const [name, cut] of orders) {
  const other = await run(cut)
  check(other.decided === forward.decided && other.listedText === forward.listedText, `the rows and the entries do not depend on the order or the cut of the batches (${name})`, `${forward.decided}\n${other.decided}`)
}

const agentRow = (key: string, isPerson: boolean) => forward.agentRows.find((r: any) => r.key === key && r.person === isPerson)
check(agentRow('access.ssh[2222].port', true)?.value?.v === 2222 && agentRow('access.ssh[2222].port', true)?.author === 'user:user-of-dev-ac-a' && agentRow('access.ssh[2222].port', false)?.value?.v === 2200 && agentRow('access.ssh[2222].port', false)?.author === 'claude:conv-1',
  'the person\'s fact and an agent\'s fact of the same key are two rows, though the agent\'s is the later: neither replaces the other', forward.agentRows.map((r: any) => `${r.key}/${r.person}`).join())
check(forward.agentRows.length === 7 && forward.agentRows.every((r: any) => r.person === r.author.startsWith('user:')),
  'the person flag of a row is the author\'s prefix; the other rows are the valid ones (the person\'s 4, the agent\'s port, panel and role)', forward.agentRows.map((r: any) => `${r.key}/${r.person}`).join())
check(['access.ssh[2222].retired', 'access.ssh.port', 'access.rdp[3389].port', 'access.ssh[22].account'].every((k) => !forward.agentRows.some((r: any) => r.key === k)),
  'an agent\'s fact that retires an entry, has no shape, has a port out of range or holds a secret is ignored')
check(agentRow('access.web[cockpit].url', false)?.value?.v === 'https://web01:9090/panel', 'a URL is stored reduced (the query is cut)', JSON.stringify(agentRow('access.web[cockpit].url', false)?.value))
check(forward.factRows.length === 5 && forward.factRows.some((r: any) => r.key === 'access.ssh[2222].port' && r.collector === 'connection.ssh') && !forward.factRows.some((r: any) => r.key === 'access.ssh[22].retired'),
  'a connection fact and a configuration fact are stored as collected facts; a connection that retires an entry is ignored', forward.factRows.map((r: any) => `${r.key}/${r.collector}`).join())

const hosts = forward.access.hosts as any[]
const entries = hosts[0]?.entries as any[]
const entry = (protocol: string, id: string, list = entries) => list.find((e) => e.protocol === protocol && e.id === id)
check(hosts.length === 1 && hosts[0].host_id === HA && entries.length === 2, 'the host has two entries; the retired one is left out', entries?.map((e) => `${e.protocol}/${e.id}`).join())
const ssh = entry('ssh', '2222')
check(ssh?.port === 2222 && ssh.winner === 'person' && ssh.account === 'deploy' && ssh.label === 'management VLAN' && ssh.last_used === '2026-12-12' && JSON.stringify(ssh.reached_from) === '["ann@jump (a1)"]' && ssh.retired === false,
  'the person\'s port wins over the connection and the agent although the agent\'s is the later; the fields of the other sources fill in', JSON.stringify(ssh));
const portSources = ssh?.sources.filter((s: any) => s.field === 'port') ?? []
check(portSources.map((s: any) => s.kind).join() === 'person,connection,agent' && portSources[0].author === 'user:user-of-dev-ac-a' && portSources[2].author === 'claude:conv-1',
  'the port has three sources in the order person, connection, agent, each with its author and date', JSON.stringify(portSources))
check(ssh?.conflict === true && ssh.differs.length === 1 && ssh.differs[0].kind === 'agent' && ssh.differs[0].value === 2200 && ssh.needs_confirmation === false && ssh.outdated === null,
  'the agent\'s different port is a conflict and is listed as the value that differs; the entry does not need confirmation', JSON.stringify(ssh?.differs))
const cockpit = entry('web', 'cockpit')
check(cockpit?.url === 'https://web01:9090/panel' && cockpit.winner === 'agent' && cockpit.needs_confirmation === true && cockpit.conflict === true && cockpit.outdated?.reason === 'gone' && cockpit.outdated.since === '2026-12-12T12:00:00.000Z',
  'a panel a collector no longer finds is outdated, rests on the agent\'s suggestion and needs confirmation', JSON.stringify(cockpit))
const retired = entry('ssh', '2201', forward.withRetired.hosts[0].entries)
check(retired?.retired === true && retired.port === 2201 && forward.withRetired.hosts[0].entries.length === 3, 'with include_retired the retired entry is listed, marked retired')
check(forward.mine === -1, 'an operator whose device uploaded nothing is told there is no such system (the entries are not readable)')

const factItems = forward.facts.items as any[]
const listedPort = factItems.find((i) => i.key === 'access.ssh[2222].port')
check(listedPort?.source === 'collected' && listedPort.agent?.author === 'user:user-of-dev-ac-a' && listedPort.conflict === false,
  'in the manager\'s fact list the person\'s fact is the one attached to the collector\'s (not the agent\'s), and the same value is no conflict', JSON.stringify(listedPort))

// A field the person emptied although a connection reported a value, and one the person recorded differently.
const beside = await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, [
    collected(18, 'access.ssh[2223].account', 'deploy', '2026-12-12T11:00:00Z', 'connection.ssh'),
    person(19, 'access.ssh[2223].account', '', '2026-12-12T12:00:00Z'),
    collected(20, 'access.ssh[2223].port', 2223, '2026-12-12T11:00:00Z', 'connection.ssh'),
    person(21, 'access.ssh[2223].port', 2224, '2026-12-12T12:00:00Z'),
  ]))
  return (await listFacts(manager(tx), SA, { prefix: 'access.' })).items as any[]
})
const emptiedField = beside.find((i) => i.key === 'access.ssh[2223].account')
const otherValue = beside.find((i) => i.key === 'access.ssh[2223].port')
check(emptiedField?.value === 'deploy' && emptiedField.agent?.value === '' && emptiedField.conflict === false && emptiedField.collected_value === null && otherValue?.conflict === true && otherValue.collected_value === 2223,
  'a field the person emptied does not differ from the collected value, as in the application; another value does', JSON.stringify([emptiedField, otherValue]))

const dl = (forward.downloaded.agent_facts as any[]).filter((f) => f.key === 'access.ssh[2222].port')
check(dl.length === 2 && dl[0].author === 'claude:conv-1' && dl[0].value === 2200 && dl[1].author === 'user:user-of-dev-ac-a' && dl[1].value === 2222,
  'the download of the system carries the agent\'s and the person\'s fact of one key as two rows (agent first, then the person), so another core keeps both', JSON.stringify(dl))
const dlFacts = (forward.downloaded.facts.items as any[]).filter((f) => f.key.startsWith('access.'))
check(dlFacts.some((f) => f.key === 'access.ssh[2222].port' && f.collector === 'connection.ssh' && f.value === 2222) && !dlFacts.some((f) => f.key === 'access.web[cockpit].url'),
  'the connection fact is in the download of the collected facts (with its collector); the fact reported gone is not', JSON.stringify(dlFacts.map((f) => f.key)))

// ---- the grouping on its own
const at = (s: string) => new Date(s)
const one = groupAccess([
  { key: 'access.ssh[22].port', value: 22, kind: 'configuration', at: at('2026-12-01T00:00:00Z'), basis: 'sshd_config', confidence: 'to_confirm', factId: 'f1', author: null, goneAt: null },
  { key: 'access.ssh[22].port', value: 2222, kind: 'agent', at: at('2026-12-02T00:00:00Z'), basis: 'saw it', confidence: null, factId: 'f2', author: 'claude:x', goneAt: null },
])
check(one[0]?.port === 22 && one[0].winner === 'configuration' && one[0].needs_confirmation === true && one[0].conflict === true, 'an unconfirmed collected fact ranks above an agent\'s, and still needs confirmation')
const none = groupAccess([{ key: 'net.hostname', value: 'a', kind: 'configuration', at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: 'read', factId: 'f3', author: null, goneAt: null }])
check(none.length === 0, 'a fact outside the family makes no entry')

// ---- the forwards of a web panel, and the states and limits of a binding
const forwards: Array<[string, string]> = [
  ['kubernetes', 'monitoring/service/grafana:3000'],
  ['aws_ssm', 'i-0123456789abcdef0/db.internal.example:5432'],
  ['gcp_iap', 'europe-west1-b/panel-1:8443'],
  ['azure_bastion', 'net-rg/shop-bastion/vm-rg/shop-vm:443'],
]
for (const [field, value] of forwards) {
  for (const writer of ['person', 'agent', 'connection', 'configuration'] as const) ok(`access.web[p].${field}`, ` ${value} `, writer, value, `${writer}: ${field} is taken, trimmed`)
  refused(`access.ssh[22].${field}`, value, 'agent', `only a web entry has ${field}`)
}
for (const [field, value] of [
  ['kubernetes', 'monitoring/deployment/grafana:3000'], ['kubernetes', '-ns/pod/a:80'], ['kubernetes', 'ns/pod/a:0'], ['kubernetes', 'ns/pod/a/b:80'],
  ['aws_ssm', 'i-123:80'], ['aws_ssm', 'mi-0123456789abcdef0/-host:80'], ['aws_ssm', 'i-01234567/a/b:80'], ['aws_ssm', 'i-01234567:65536'],
  ['gcp_iap', 'europe-west1/panel:80'], ['gcp_iap', 'europe-west1-b/-panel:80'], ['gcp_iap', 'europe-west1-b/panel'],
  ['azure_bastion', 'rg/bastion/vm:80'], ['azure_bastion', 'rg./bastion/rg/vm:80'], ['azure_bastion', 'rg/bastion/rg/vm-:80'], ['azure_bastion', 'rg/-b/rg/vm:80'],
] as const) refused(`access.web[p].${field}`, value, 'agent', `${field} of the form ${value} is refused`)
ok('access.web[p].via', 'jump@gw.example:22', 'person', 'jump@gw.example:22', 'a web panel behind an SSH host has its SSH end')
refused('access.ssh[22].via', 'jump@gw.example:22', 'person', 'an ssh entry has no via')
{
  // The time of the check grows with the length only: a name that fails at its end is refused at once.
  const port = (value: string) => checkAccessFact('access.serial[slow].serial_port', value, 'person')
  const long = `/dev${'/!'.repeat(148)}`
  const from = performance.now()
  // The value is trimmed before the check, so the space stands before a last character.
  const refused = [`/dev${'/!'.repeat(25)} x`, `/dev${'/!'.repeat(147)} x`].every((v) => port(v) === null)
  const took = performance.now() - from
  check(refused && took < 50, 'a long name of a serial port that fails at its end is refused at once', `${Math.round(took)} ms`)
  check(port(long) === long && port(`${long}/!!`) === null, 'a name of 300 characters is taken and a longer one is not')
  const names: Array<[string, boolean]> = [['/dev/ttyUSB0', true], ['/dev/serial/by-id/usb-A_B-if00', true], ['/dev/a/b/c', true], ['COM3', true], ['COM999', true], ['/dev', false], ['/dev/', false], ['/dev//a', false], ['/dev/a/', false], ['/dev/./a', false], ['/dev/a/..', false],
    ['/devx/a', false], ['x/dev/a', false], ['/dev/a b', false], ['/dev/ą', false], ['/dev/a\u007f', false], ['/dev/a\n', false], ['/dev/$a', false], ['/dev/a|b', false], ['COM0', false], ['COM1000', false]]
  const wrong = names.filter(([name, ok]) => (port(name) === name) !== ok)
  check(wrong.length === 0, 'the names of serial ports that are taken are those of the application (`valid_serial_port`)', JSON.stringify(wrong))
}
const adapter = '/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_TEST0001-if00-port0'
for (const writer of ['person', 'agent', 'connection'] as const) {
  ok('access.serial[a].serial_port', adapter, writer, adapter, `${writer}: a serial port by its stable name is taken`)
  ok('access.serial[a].line', '115200 8N1 rtscts', writer, '115200 8N1 rtscts', `${writer}: the settings of the line are taken`)
  ok('access.serial[a].core', 'admin@jump-example (core-aaaa)', writer, 'admin@jump-example (core-aaaa)', `${writer}: the core of the port is taken`)
}
for (const [field, value] of [['serial_port', '/etc/passwd'], ['serial_port', '/dev/../etc/passwd'], ['serial_port', 'COM0'], ['serial_port', '/dev/a;b'], ['line', '9600'], ['line', '40 8N1'], ['line', '9600 9N1'], ['line', '9600 8N1 other'], ['port', 23], ['address', 'sw01']] as const)
  refused(`access.serial[a].${field}`, value, 'person', `a serial entry takes no ${field} ${value}`)
refused('access.telnet[23].serial_port', 'COM3', 'person', 'only a serial entry has a serial port')
ok('access.telnet[23].port', '23', 'agent', 23, 'a telnet entry has a port')
for (const state of ['needs_person', 'tool_missing', 'failed']) ok('access.k8s[p].state', state, 'connection', state, `the state ${state} of a binding is taken`)
const rights = (bytes: number) => `shop: ${'e'.repeat(bytes - 'shop: '.length)}`
ok('access.k8s[p].rights', rights(1000), 'connection', rights(1000), 'rights of 1000 bytes are taken')
refused('access.k8s[p].rights', rights(1001), 'connection', 'rights of more than 1000 bytes are refused, not cut')

const route = groupAccess([
  { key: 'access.web[p].url', value: 'http://grafana:3000', kind: 'person', at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: null, factId: 'r1', author: 'user:u', goneAt: null },
  { key: 'access.web[p].kubernetes', value: 'monitoring/service/grafana:3000', kind: 'agent', at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: null, factId: 'r2', author: 'claude:x', goneAt: null },
])
check(route[0]?.kubernetes === 'monitoring/service/grafana:3000' && route[0].aws_ssm === null && route[0].needs_confirmation === true, 'a forward an agent added waits for a confirmation', JSON.stringify(route))
const checked = groupAccess([
  { key: 'access.k8s[p].context', value: 'prod', kind: 'connection', at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: 'read', factId: 'b1', author: null, goneAt: null },
  { key: 'access.k8s[p].server', value: 'https://api.example.test', kind: 'connection', at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: 'to_confirm', factId: 'b2', author: null, goneAt: null },
])
check(checked[0]?.needs_confirmation === false, 'what only the core\'s check writes is not something a person confirms', JSON.stringify(checked))
const usedOnly = [
  { key: 'access.web[p].last_used', value: '2026-12-01', kind: 'connection' as const, at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: 'read', factId: 'u1', author: null, goneAt: null },
  { key: 'access.web[p].reached_from', value: ['ann@jump (core-aaaa)'], kind: 'connection' as const, at: at('2026-12-01T00:00:00Z'), basis: 'x', confidence: 'read', factId: 'u2', author: null, goneAt: null },
]
check(groupAccess(usedOnly, true).length === 0 && groupAccess([...usedOnly, { ...usedOnly[0]!, key: 'access.web[p].url', value: 'http://a.example' }]).length === 1, 'that something was used is no way in by itself')

// A connection makes an entry of its own; the one a person or an agent named is the same panel once a connection used it.
const say = (key: string, value: unknown, kind: 'person' | 'agent' | 'connection', n: string, day = '2026-12-01') => ({ key, value: value as string, kind, at: at(`${day}T00:00:00Z`), basis: 'x', confidence: kind === 'connection' ? 'read' : null, factId: n, author: kind === 'connection' ? null : 'claude:x', goneAt: null })
const made = [
  say('access.web[https-443].url', 'https://sw01.example.test', 'connection', 'o1'), say('access.web[https-443].last_used', '2026-12-05', 'connection', 'o2'), say('access.web[https-443].reached_from', ['ann@jump (core-aaaa)'], 'connection', 'o3'),
]
const panelNamed = [say('access.web[panel].url', 'https://SW01.example.test:443/admin', 'agent', 'n1'), say('access.web[panel].last_used', '2026-12-02', 'connection', 'n2'), say('access.web[panel].reached_from', ['bob@pc (core-bbbb)'], 'connection', 'n3')]
const folded = groupAccess([...made, ...panelNamed])
check(folded.length === 1 && folded[0]!.id === 'panel' && folded[0]!.last_used === '2026-12-05' && folded[0]!.reached_from.length === 2, 'one panel is one entry', JSON.stringify(folded))
check(groupAccess([...made, panelNamed[0]!]).length === 2, 'an entry that nobody used stays beside the one a connection made')
check(groupAccess([...made, ...panelNamed, say('access.web[panel].via', 'ops@jump.example.test:22', 'person', 'n4')]).length === 2, 'another route is another way in')
const put = say('access.web[panel].retired', true, 'person', 'n5')
check(groupAccess([...made, ...panelNamed, put]).length === 0 && groupAccess([...made, ...panelNamed, put], true).length === 1, 'a retired panel does not come back under its other id')
const box = [say('access.ssh[2222].port', 2222, 'connection', 's1'), say('access.ssh[2222].address', 'sw01.example.test', 'connection', 's2')]
check(groupAccess([...box, say('access.ssh[admin].port', 2222, 'agent', 's3'), say('access.ssh[admin].address', 'SW01.example.test', 'connection', 's4')]).length === 1 && groupAccess([...box, say('access.ssh[admin].port', 2222, 'agent', 's3'), say('access.ssh[admin].address', '192.0.2.4', 'connection', 's4')]).length === 2, 'the same for an address and a port')

// Items uploaded before the server knew the fields are kept; the rebuild of the upgrade (a new models version) folds them.
const HB = 'ac010000-0000-4000-8000-0000000000b1'
const onHost = (draft: Draft): Draft => ({ ...draft, payload: { ...draft.payload, host_id: HB, fact: { ...(draft.payload.fact as object), host_id: HB } } })
const earlier = [
  person(32, 'access.web[a].url', 'http://a.example:3000', '2026-12-12T09:00:00Z'),
  person(33, 'access.web[a].aws_ssm', 'i-01234567:3000', '2026-12-12T09:00:00Z'),
  agentFact(34, 'access.web[b].url', 'http://b.example:3000', '2026-12-12T09:00:00Z'),
  agentFact(35, 'access.web[b].gcp_iap', 'europe-west1-b/panel:3000', '2026-12-12T09:00:00Z'),
  collected(36, 'access.web[c].url', 'http://c.example:3000', '2026-12-12T09:00:00Z', 'connection.web'),
  collected(37, 'access.web[c].azure_bastion', 'rg/bastion/rg/vm:3000', '2026-12-12T09:00:00Z', 'connection.web'),
  collected(38, 'access.web[c].kubernetes', 'ns/pod/grafana:3000', '2026-12-12T09:00:00Z', 'connection.web'),
  collected(39, 'access.k8s[p].state', 'needs_person', '2026-12-12T09:00:00Z', 'connection.k8s'),
  collected(40, 'access.k8s[p].context', 'prod', '2026-12-12T09:00:00Z', 'connection.k8s'),
].map(onHost)
const upgraded = await inRollback(async (tx) => {
  await store(tx, earlier)
  await tx.insert(readModelState).values({ name: 'sync-models', version: MODELS_VERSION - 1 }).onConflictDoUpdate({ target: readModelState.name, set: { version: MODELS_VERSION - 1 } })
  const before = (await listAccess(manager(tx), SA, {}).catch(() => ({ hosts: [] as any[] }))).hosts.length
  const report = await ensureModelsReport(tx as unknown as Db)
  const after = (await listAccess(manager(tx), SA, {})).hosts.find((h: any) => h.host_id === HB)?.entries as any[] | undefined
  return { before, report, after }
})
const found = (id: string) => upgraded.after?.find((e) => e.id === id)
check(upgraded.before === 0 && (upgraded.report?.replayed ?? 0) >= earlier.length, 'items stored before the upgrade are not in the models, and the version makes the upgrade rebuild', JSON.stringify(upgraded.report))
check(found('a')?.aws_ssm === 'i-01234567:3000' && found('b')?.gcp_iap === 'europe-west1-b/panel:3000' && found('c')?.azure_bastion === 'rg/bastion/rg/vm:3000' && found('c')?.kubernetes === 'ns/pod/grafana:3000' && upgraded.after?.find((e) => e.protocol === 'k8s')?.binding?.state === 'needs_person',
  'after the rebuild the forwards of a person, an agent and a connection, and the new state, are in the entries without a new upload', JSON.stringify(upgraded.after))

await pool.end()
process.exit(fails > 0 ? 1 : 0)
