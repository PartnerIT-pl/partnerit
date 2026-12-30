// Unit checks of the fold of agents' facts (change kind `agent_fact_added`, server/lib/models/agent-facts.ts) and of how the
// manager's fact list shows them (server/lib/manager/knowledge.ts) against the test database: the same items applied in
// several orders and batch cuts give the same rows (the latest of a key wins, whatever arrives first), an invalid fact is
// ignored, a fact of the host holds in every system it is in, an agent's value that differs from a collector's is a conflict
// and the collector's value is the one shown, a key a collector reported gone shows the agent's fact, and an operator reads
// only their own uploads, and of the download of a system (`describe`, GET /api/sync/registry/systems/<id>), which carries the agents' facts
// of its hosts, paged on their own, and counts them in the host's last-seen time. What an agent took back (`kb_retract`) is folded
// in any order, shown nowhere, and given to the other cores. Every run happens in a transaction that is rolled back, so nothing stays in the database. Run by
// tests/e2e.sh as `npx tsx tests/agent-facts-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq, inArray } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { listAccess, listFacts, sameValue } from '../server/lib/manager/knowledge'
import type { Scope } from '../server/lib/manager/common'
import type { ModelItem } from '../server/lib/models/util'
import { rebuildModels } from '../server/lib/models/rebuild'
import { describe } from '../server/lib/registry'
import type { Db } from '../server/lib/db'
import { kbAgentFact, kbNote, registryDownload, registryHost, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const NIL = '00000000-0000-0000-0000-000000000000'
const SA = 'af010000-0000-4000-8000-000000000001'
const HA = 'af010000-0000-4000-8000-0000000000a1'
const FACTS = Array.from({ length: 12 }, (_, i) => `af010000-0000-4000-8000-0000000000f${i.toString(16)}`)

interface Draft { device: string; kind: string; payload: Record<string, unknown> }
const agentFact = (n: number, key: string, value: unknown, at: string, extra: Record<string, unknown> = {}, system = SA, device = 'dev-af-a'): Draft => ({
  device,
  kind: 'agent_fact_added',
  payload: {
    seq: n, at, system_id: system, fact_id: FACTS[n], host_id: HA,
    fact: { id: FACTS[n], host_id: HA, subject: 'service', key, value, basis: 'systemctl status nginx: active (running)', protocol: 'ssh', session: 'ai-web01', author: 'claude:conv-1', recorded_at: at, ...extra },
  },
})
const collected = (n: number, key: string, value: unknown, at: string): Draft => ({
  device: 'dev-af-a',
  kind: 'fact_added',
  payload: { seq: n, at, system_id: SA, fact_id: FACTS[n], host_id: HA, fact: { id: FACTS[n], host_id: HA, key, value, collector: 'linux.identity', command: `read ${key}`, collected_at: at, confidence: 'read' } },
})
const gone = (n: number, factId: string, at: string): Draft => ({ device: 'dev-af-a', kind: 'fact_gone', payload: { seq: n, at, system_id: SA, fact_id: factId, host_id: HA, key: 'x', collector: 'linux.identity', gone_at: at } })

const drafts: Draft[] = [
  agentFact(0, 'svc[nginx].role', 'reverse proxy', '2026-12-12T10:00:00Z'),
  agentFact(1, 'svc[nginx].role', 'web server', '2026-12-12T11:00:00Z', { basis: 'the nginx.conf on the host', protocol: 'web', session: null }),
  agentFact(2, 'svc[nginx].role', 'stale value', '2026-12-12T09:00:00Z'),
  agentFact(3, 'net.hostname', 'web-alias', '2026-12-12T10:00:00Z'),
  agentFact(4, 'hardware.virtualisation', 'kvm', '2026-12-12T10:00:00Z', {}, NIL),
  agentFact(5, 'net.listen[tcp/5432].process', '5432', '2026-12-12T10:00:00Z', { subject: 'port' }),
  // not valid: no basis, a channel that is not a name, an author missing, a value that is too large, a key missing
  agentFact(6, 'invalid.basis', 'x', '2026-12-12T10:00:00Z', { basis: '' }),
  agentFact(7, 'invalid.channel', 'x', '2026-12-12T10:00:00Z', { protocol: 'SSH ' }),
  agentFact(8, 'invalid.author', 'x', '2026-12-12T10:00:00Z', { author: null }),
  agentFact(9, 'invalid.size', 'x'.repeat(9000), '2026-12-12T10:00:00Z'),
  agentFact(10, '', 'x', '2026-12-12T10:00:00Z'),
  collected(11, 'net.hostname', 'web01', '2026-12-12T08:00:00Z'),
  collected(0, 'net.listen[tcp/5432].process', 5432, '2026-12-12T08:00:00Z'),
]
// A collected fact the agent also recorded, then reported gone: the agent's fact is shown alone.
const agentAndGone: Draft[] = [
  agentFact(1, 'os.release.version_id', '12', '2026-12-12T10:00:00Z', { subject: 'os' }),
  collected(2, 'os.release.version_id', '11', '2026-12-12T08:00:00Z'),
  gone(3, FACTS[2]!, '2026-12-12T09:00:00Z'),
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

async function run(cut: (items: ModelItem[]) => ModelItem[][], list: Draft[] = drafts) {
  return inRollback(async (tx) => {
    for (const batch of cut(await store(tx, list))) await applyItems(tx, batch)
    const rows = await tx.select().from(kbAgentFact).where(inArray(kbAgentFact.hostId, [HA])).orderBy(kbAgentFact.systemId, kbAgentFact.key)
    // the ids of items differ between runs: compare what the fold decided
    const decided = JSON.stringify(rows.map(({ itemId: _item, ...row }: any) => row))
    const listed = await listFacts(manager(tx), SA, {})
    const mine = await listFacts({ db: tx, userId: 'user-of-dev-af-b', all: false }, SA, {})
    return { decided, rows, listed, listedText: JSON.stringify(listed), mineTotal: mine.total }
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
  check(other.decided === forward.decided && other.listedText === forward.listedText, `the rows and the listing do not depend on the order or the cut of the batches (${name})`, `${forward.decided}\n${other.decided}`)
}

const row = (key: string, system = SA) => forward.rows.find((r: any) => r.key === key && r.systemId === system)
check(row('svc[nginx].role')?.value?.v === 'web server' && row('svc[nginx].role')?.channel === 'web' && row('svc[nginx].role')?.session === null, 'of the facts of one key the latest (time, item) wins, with its own channel, session and basis', JSON.stringify(row('svc[nginx].role')))
check(forward.rows.length === 4 && ['invalid.basis', 'invalid.channel', 'invalid.author', 'invalid.size'].every((k) => !row(k)), 'a fact without a basis, with a channel that is not a name, without an author, with a value that is too large or without a key is ignored', forward.rows.map((r: any) => r.key).join())
check(row('hardware.virtualisation', NIL)?.systemId === NIL && row('svc[nginx].role')?.author === 'claude:conv-1' && row('net.listen[tcp/5432].process')?.subject === 'port', 'a fact of the host is kept under the nil system, with its author and subject')

const items = forward.listed.items as any[]
const item = (key: string) => items.find((i) => i.key === key)
check(forward.listed.total === 4 && items.length === 4, 'the list holds one row per key: the collected key and the agent key of the same name are one row, the host-wide fact is among them', items.map((i) => i.key).join())
const hostname = item('net.hostname')
check(hostname?.source === 'collected' && hostname.value === 'web01' && hostname.conflict === true && hostname.collected_value === 'web01' && hostname.agent?.value === 'web-alias' && hostname.agent.channel === 'ssh' && hostname.agent.session === 'ai-web01' && hostname.agent.author === 'claude:conv-1' && hostname.agent.basis.length > 0 && hostname.agent.recorded_at === '2026-12-12T10:00:00.000Z',
  'a value that differs from the collector\'s is a conflict: the collector\'s value is shown, the agent\'s fact is attached with its channel, session, basis, author and date', JSON.stringify(hostname))
const listen = item('net.listen[tcp/5432].process')
check(listen?.source === 'collected' && listen.conflict === false && listen.collected_value === null && listen.agent?.value === '5432', 'an agent\'s value that says the same as the collector\'s (text against a number) is no conflict')
const role = item('svc[nginx].role')
check(role?.source === 'agent' && role.conflict === false && role.value === 'web server' && role.collector === null && role.collected_at === '2026-12-12T11:00:00.000Z' && role.agent.channel === 'web', 'a key only an agent recorded is a row of source "agent" with the agent\'s value and date', JSON.stringify(role))
check(item('hardware.virtualisation')?.source === 'agent', 'a fact of the host (nil system) is shown in each system the host is in')
check(forward.mineTotal === 0, 'an operator whose device uploaded nothing sees none of the facts')

const second = await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, agentAndGone))
  const all = await listFacts(manager(tx), SA, {})
  const withGone = await listFacts(manager(tx), SA, { include_gone: '1' })
  return { all, withGone }
})
const only = (second.all.items as any[]).find((i) => i.key === 'os.release.version_id')
check(second.all.total === 1 && only?.source === 'agent' && only.value === '12' && only.conflict === false, 'a key the collector reported gone shows the agent\'s fact alone', JSON.stringify(second.all.items))
const goneRow = (second.withGone.items as any[]).find((i) => i.key === 'os.release.version_id')
check(second.withGone.total === 1 && goneRow?.source === 'collected' && goneRow.gone_at !== null && goneRow.conflict === false && goneRow.agent?.value === '12', 'with include_gone the gone collected fact is the row, with the agent\'s fact attached and no conflict', JSON.stringify(second.withGone.items))

check(sameValue(' 5432 ', 5432) && sameValue(true, 'true') && sameValue({ a: 1 }, { a: 1 }) && !sameValue('a', 'b') && !sameValue(null, 'x'), 'values compare as text for scalars and as JSON otherwise')

// The facts of a system place its hosts (the fold derives the placement), so only the registry rows are added.
// The download of a system carries the agents' facts of its hosts (what a core on another computer merges), and a host's
// last-seen time counts them.
const described = await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts))
  const old = new Date('2026-12-01T00:00:00Z')
  await tx.insert(registrySystem).values({ systemId: SA, name: 'Billing', nameRank: 1, nameAt: old, nameItem: 1, prefix: 'bil', createdRank: 1, createdAt: old, createdItem: 1, firstSeenAt: old, lastSeenAt: old })
  await tx.insert(registryHost).values({ hostId: HA, machineName: 'web01', nameAt: old, nameItem: 1, firstSeenAt: old, lastSeenAt: old, lastSeenItem: 1, lastSeenUserId: 'user-of-old', lastSeenDeviceId: 'dev-old' })
  const who = { userId: 'user-of-manager', deviceId: 'dev-af-manager' }
  const all = await describe(tx as unknown as Db, who, SA, {})
  const one = await describe(tx as unknown as Db, who, SA, { agent_facts_limit: '1' })
  const two = await describe(tx as unknown as Db, who, SA, { agent_facts_limit: '3', agent_facts_page: '2' })
  const bad = await describe(tx as unknown as Db, who, SA, { agent_facts_limit: '501' }).then(() => false, () => true)
  // The downloads list: a refresh is recorded only when the device has no record of the system yet.
  const downloadsOf = async (device: string) => (await tx.select().from(registryDownload).where(eq(registryDownload.deviceId, device))).length
  const refresher = { userId: 'user-of-manager', deviceId: 'dev-af-refresh' }
  await describe(tx as unknown as Db, refresher, SA, { refresh: '1' })
  const afterFirstRefresh = await downloadsOf(refresher.deviceId)
  await describe(tx as unknown as Db, refresher, SA, {})
  const afterDownload = await downloadsOf(refresher.deviceId)
  await describe(tx as unknown as Db, refresher, SA, { refresh: '1' })
  await describe(tx as unknown as Db, refresher, SA, { refresh: '1', agent_facts_page: '2' })
  const afterRefreshes = await downloadsOf(refresher.deviceId)
  // Starting from a later page does not keep the download out of the list, and the next pages of it add nothing.
  const pager = { userId: 'user-of-manager', deviceId: 'dev-af-page2' }
  await describe(tx as unknown as Db, pager, SA, { page: '2' })
  await describe(tx as unknown as Db, pager, SA, { page: '3' })
  const afterLaterPages = await downloadsOf(pager.deviceId)
  const badRefresh = await describe(tx as unknown as Db, refresher, SA, { refresh: 'yes' }).then(() => false, () => true)
  return { all, one, two, bad, afterFirstRefresh, afterDownload, afterRefreshes, afterLaterPages, badRefresh }
})
const dl = described.all.agent_facts as any[]
const dlRole = dl.find((f) => f.key === 'svc[nginx].role')
check(described.all.agent_facts_total === 4 && dl.length === 4 && described.all.agent_facts_page === 1 && described.all.agent_facts_limit === 500,
  'the download lists the current agent\'s fact of each host and key, one row each, in order of host and key', dl.map((f) => f.key).join())
check(dlRole?.value === 'web server' && dlRole.system_id === SA && dlRole.channel === 'web' && dlRole.session === null && dlRole.author === 'claude:conv-1' && dlRole.basis.length > 0 && dlRole.subject === 'service' && dlRole.recorded_at === '2026-12-12T11:00:00.000Z' && dlRole.fact_id === FACTS[1] && dlRole.device?.id === 'dev-af-a',
  'an agent\'s fact in the download keeps its value, channel, session, author, basis, subject, date and the device that uploaded it', JSON.stringify(dlRole))
check(dl.find((f) => f.key === 'hardware.virtualisation')?.system_id === null, 'a fact of the host in every system has a null system in the download')
check(described.one.agent_facts.length === 1 && described.one.agent_facts_total === 4 && described.two.agent_facts.length === 1 && described.two.agent_facts[0].key === dl[3].key && described.bad,
  'the agents\' facts are paged on their own and a page limit above 500 is refused', JSON.stringify(described.two.agent_facts))
check(described.all.hosts[0]?.last_seen_at === '2026-12-12T11:00:00.000Z', 'the last-seen time of a host counts its agents\' facts', String(described.all.hosts[0]?.last_seen_at))
check(described.afterFirstRefresh === 1 && described.afterDownload === 2 && described.afterRefreshes === 2 && described.badRefresh,
  'a refresh from a device without a record counts as a download, one from a device with a record is not recorded again, and refresh accepts only 1', JSON.stringify([described.afterFirstRefresh, described.afterDownload, described.afterRefreshes, described.badRefresh]))

check(described.afterLaterPages === 1, 'a download that starts at a later page is recorded once', String(described.afterLaterPages))

// Two users state the same key: each keeps their own row, a later statement of the other user replaces nothing, the person's
// slot belongs to the sender (an author that names another account is an agent's fact, stored as relayed by its sender), and a reader gets one row per slot:
// the latest of the rows of the host's first reporter (another user's statement about the host is theirs to read, not what the other cores take over). Replayed in any order the rows are the same.
const shared = await inRollback(async (tx) => {
  const key = 'svc[nginx].role'
  const fromA = agentFact(0, key, 'owned by A', '2026-12-12T10:00:00Z', { author: 'user:user-of-dev-af-a', protocol: 'other', session: null, basis: 'entered in the Systems view' })
  const fromB = agentFact(1, key, 'claimed by B', '2026-12-12T11:00:00Z', { author: 'user:user-of-dev-af-a', protocol: 'other', session: null, basis: 'entered in the Systems view' })
  fromB.device = 'dev-af-b'
  const ownB = agentFact(2, key, 'B on its own', '2026-12-12T12:00:00Z', { author: 'user:user-of-dev-af-b', protocol: 'other', session: null, basis: 'entered in the Systems view' })
  ownB.device = 'dev-af-b'
  // The agent's own statement of the first reporter, older than the other user's statements of the same key.
  const agentA = agentFact(3, key, 'agent of A', '2026-12-12T09:00:00Z')
  const [a, b, c, d] = await store(tx, [fromA, fromB, ownB, agentA]) as [ModelItem, ModelItem, ModelItem, ModelItem]
  await applyItems(tx, [a])
  await applyItems(tx, [b])
  const afterClaim = await tx.select().from(kbAgentFact).where(inArray(kbAgentFact.hostId, [HA]))
  await applyItems(tx, [c])
  const afterOwn = await tx.select().from(kbAgentFact).where(inArray(kbAgentFact.hostId, [HA]))
  await applyItems(tx, [d])
  const old = new Date('2026-12-01T00:00:00Z')
  await tx.insert(registrySystem).values({ systemId: SA, name: 'Billing', nameRank: 1, nameAt: old, nameItem: 1, prefix: 'bil', createdRank: 1, createdAt: old, createdItem: 1, firstSeenAt: old, lastSeenAt: old })
  await tx.insert(registryHost).values({ hostId: HA, machineName: 'web01', nameAt: old, nameItem: 1, firstSeenAt: old, lastSeenAt: old, lastSeenItem: 1, lastSeenUserId: 'user-of-old', lastSeenDeviceId: 'dev-old' })
  const read = await describe(tx as unknown as Db, { userId: 'user-of-reader', deviceId: 'dev-af-reader' }, SA, {})
  return { afterClaim, afterOwn, read }
})
const rowOf = (rows: any[], user: string, person: boolean) => rows.find((r) => r.userId === user && r.person === person)
check(shared.afterClaim.length === 2 && rowOf(shared.afterClaim, 'user-of-dev-af-a', true)?.value?.v === 'owned by A' && rowOf(shared.afterClaim, 'user-of-dev-af-b', false)?.value?.v === 'claimed by B',
  'a later statement of another user does not replace the first user\'s row: both are kept, each under its sender', JSON.stringify(shared.afterClaim.map((r: any) => [r.userId, r.person, r.value])))
check(rowOf(shared.afterClaim, 'user-of-dev-af-b', false)?.author === 'relayed-by:user-of-dev-af-b', 'an author that names another account is stored as relayed by the sender, and the fact is an agent\'s, not the person\'s')
check(shared.afterOwn.length === 3 && rowOf(shared.afterOwn, 'user-of-dev-af-b', true)?.value?.v === 'B on its own', 'the person\'s own fact (the author names the sender) has its slot, apart from the agent\'s row of the same user')
const sharedDl = (shared.read.agent_facts as any[]).filter((f) => f.key === 'svc[nginx].role')
check(sharedDl.length === 2 && sharedDl.find((f) => f.author === 'user:user-of-dev-af-a')?.value === 'owned by A' && sharedDl.find((f) => f.author === 'claude:conv-1')?.value === 'agent of A',
  'a reader gets one row per slot of the first reporter of the host: a later statement of another user (the agent slot or the person\'s own) takes the place of none', JSON.stringify(sharedDl.map((f) => [f.author, f.value])))

// What an agent took back (`kb_retract`): the later of a value and a retraction holds whatever the order, the pages show neither, the
// download gives the retraction to the other cores, a later value brings the key back, and another user's retraction ends only their own row.
const URL_KEY = 'access.web[https-443].url'
const back = (n: number, key: string, at: string, system = SA, device = 'dev-af-a', extra: Record<string, unknown> = {}) =>
  agentFact(n, key, '', at, { retracted: true, basis: 'the page is another host\'s', session: null, author: 'codex:conv-2', ...extra }, system, device)
const bob = (d: Draft): Draft => ({ ...d, device: 'dev-af-b' })
const taken: Draft[] = [
  agentFact(0, URL_KEY, 'https://wrong.example.test', '2026-12-12T10:00:00Z', {}, NIL),
  back(1, URL_KEY, '2026-12-12T11:00:00Z', NIL),
  // Taken back and recorded again.
  agentFact(2, 'svc[a].role', 'wrong', '2026-12-12T10:00:00Z'),
  back(3, 'svc[a].role', '2026-12-12T11:00:00Z'),
  agentFact(4, 'svc[a].role', 'right', '2026-12-12T12:00:00Z'),
  // Taken back in the placement only: the fact of the host stays.
  agentFact(5, 'svc[b].role', 'of the host', '2026-12-12T10:00:00Z', {}, NIL),
  agentFact(6, 'svc[b].role', 'of the placement', '2026-12-12T10:30:00Z'),
  back(7, 'svc[b].role', '2026-12-12T11:00:00Z'),
  // Bob, who reported the host second: his retraction ends his row and not the first reporter's; the first reporter's ends what others see of his.
  bob(back(8, 'svc[b].role', '2026-12-12T13:00:00Z', NIL)),
  bob(agentFact(9, 'svc[c].role', 'of Bob', '2026-12-12T10:00:00Z')),
  back(10, 'svc[c].role', '2026-12-12T11:00:00Z'),
  // Only a person's name on it: not an agent's to take back.
  back(11, 'svc[b].role', '2026-12-12T14:00:00Z', NIL, 'dev-af-a', { author: 'user:user-of-dev-af-a' }),
]
const retractions = (cut: (items: ModelItem[]) => ModelItem[][], rebuilt = false) =>
  inRollback(async (tx) => {
    for (const batch of cut(await store(tx, taken))) await applyItems(tx, batch)
    if (rebuilt) await rebuildModels(tx as unknown as Db)
    const old = new Date('2026-12-01T00:00:00Z')
    await tx.insert(registrySystem).values({ systemId: SA, name: 'Billing', nameRank: 1, nameAt: old, nameItem: 1, prefix: 'bil', createdRank: 1, createdAt: old, createdItem: 1, firstSeenAt: old, lastSeenAt: old }).onConflictDoNothing()
    const rows = await tx.select().from(kbAgentFact).where(eq(kbAgentFact.hostId, HA)).orderBy(kbAgentFact.systemId, kbAgentFact.key, kbAgentFact.userId)
    const reader = { userId: 'user-of-reader', deviceId: 'dev-af-reader' }
    const read = await describe(tx as unknown as Db, reader, SA, {})
    const paged: any[] = []
    for (let page = 1; page <= 6; page++) paged.push(...(await describe(tx as unknown as Db, reader, SA, { agent_facts_limit: '1', agent_facts_page: String(page) })).agent_facts)
    return {
      rows: JSON.stringify(rows.map(({ itemId: _item, ...r }: any) => r)), read, paged,
      listed: await listFacts(manager(tx), SA, {}), access: await listAccess(manager(tx), SA, {}), bobs: await listFacts({ db: tx, userId: 'user-of-dev-af-b', all: false }, SA, {}),
    }
  })
// The first item decides who reported the host first, so Alice's first one always comes first.
const taken1 = await retractions((i) => [i])
for (const [name, cut, rebuilt] of [
  ['reversed', (i: ModelItem[]) => [[i[0]!], [...i.slice(1)].reverse()], false],
  ['one by one, reversed', (i: ModelItem[]) => [i[0]!, ...i.slice(1).reverse()].map((x) => [x]), false],
  ['rebuilt', (i: ModelItem[]) => [i], true],
] as const) {
  const other = await retractions(cut, rebuilt)
  check(other.rows === taken1.rows && JSON.stringify(other.read.agent_facts) === JSON.stringify(taken1.read.agent_facts), `retractions give the same rows and the same download (${name})`, `${taken1.rows}\n${other.rows}`)
}
const listedNow = (taken1.listed.items as any[]).map((i) => `${i.key}=${i.value}`).sort().join()
check(listedNow === 'svc[a].role=right,svc[b].role=of the host' && taken1.listed.total === 2, 'the list and its count leave out what was taken back, and show a key recorded again and the host\'s own fact', listedNow)
check(taken1.access.hosts.length === 0, 'an access entry whose only field was taken back is not listed', JSON.stringify(taken1.access.hosts))
const bobs = (taken1.bobs.items as any[]).map((i) => i.key).join()
check(bobs === 'svc[c].role', 'a user\'s own list keeps their fact that another user took back, and not the one they took back themselves', bobs)
const given = (taken1.read.agent_facts as any[]).map((f) => [f.key, f.system_id === null ? 'host' : 'placement', f.retracted, f.value, f.basis === null].join(' '))
check(JSON.stringify(given) === JSON.stringify([
  `${URL_KEY} host true  true`, 'svc[a].role placement false right false', 'svc[b].role host false of the host false', 'svc[b].role placement true  true', 'svc[c].role placement true  true',
]) && taken1.read.agent_facts_total === 5, 'the download gives the current facts and the retractions of each place, without a value or a reason', JSON.stringify(given))
check(JSON.stringify(taken1.paged) === JSON.stringify(taken1.read.agent_facts), 'the pages of the download hold the same rows in the same order')

// An agent's note taken back: the deletion of its writer's user folds as a person's does; another user's is about a note of that user.
const notesAfter = await inRollback(async (tx) => {
  const note = (id: string, extra: Record<string, unknown> = {}) => ({ id, document_id: `host:${HA}`, kind: 'observation', text: 'Wrong.', basis: 'a guess', author: 'claude:conv-1', created_at: '2026-12-12T10:00:00Z', refs: [], ...extra })
  const item = (device: string, kind: string, id: string, extra: Record<string, unknown> = {}): Draft => ({ device, kind, payload: { at: '2026-12-12T11:00:00Z', system_id: SA, document_id: `host:${HA}`, host_id: HA, note_id: id, note: note(id, extra) } })
  const gone = { text: '', basis: '', deleted_at: '2026-12-12T11:00:00Z', deleted_by: 'codex:conv-2', deleted_why: 'a guess' }
  await applyItems(tx, await store(tx, [item('dev-af-a', 'note_added', 'af-n1'), item('dev-af-a', 'note_added', 'af-n2'), item('dev-af-a', 'note_deleted', 'af-n1', gone), item('dev-af-b', 'note_deleted', 'af-n2', gone)]))
  return tx.select().from(kbNote).where(inArray(kbNote.noteId, ['af-n1', 'af-n2'])).orderBy(kbNote.noteId, kbNote.userId)
})
check(notesAfter.length === 3 && notesAfter[2].userId !== notesAfter[1].userId && notesAfter[0].text === null && notesAfter[0].deletedAt !== null && notesAfter[1].text === 'Wrong.' && notesAfter[1].deletedAt === null,
  'an agent\'s note is deleted by the user whose agent wrote it and not by another user', JSON.stringify(notesAfter))

await pool.end()
process.exit(fails > 0 ? 1 : 0)
