// Clusters and cloud accounts on the server (package 3b, job-iwj4.8): the folding of the new items and fields, the scope of a placement
// and the filter that shows a reader of one system only its part of a cluster or an account, the identity rules, the lookup, the
// manager's list and detail, the rules of access, and the upgrade of the models. The items are the ones the application's feeder really
// writes: tests/fixtures/cluster-items.json is recorded by `cargo test -p partnerit-feed --test recorded`, which fails when the wire
// changes, so both sides agree on the names of the fields.
// Every run happens in a transaction that is rolled back. Run by tests/e2e.sh as `npx tsx tests/clusters-fold.ts` (DATABASE_URL set);
// one PASS/FAIL line per assertion.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { eq, inArray } from 'drizzle-orm'
import { createDb, type Db } from '../server/lib/db'
import { applyItems } from '../server/lib/models/apply'
import { ensureModels, MODELS_VERSION, rebuildModels } from '../server/lib/models/rebuild'
import { authorityOf, FINGERPRINT_RECORD_KIND, scopeOf } from '../server/lib/models/registry'
import { checkAccessFact } from '../server/lib/models/access'
import type { ModelItem } from '../server/lib/models/util'
import { collisionsOf, describe, duplicateOf, hostsOf, lookup, parseLookup, BadRequest } from '../server/lib/registry'
import { coversKey, identityOf, placementsOf, relation, relatedOf, rightsInScope, routeInScope, scopesIn } from '../server/lib/clusters'
import { listRecords, recordDetail } from '../server/lib/clusters'
import { incidentDetail, listIncidents } from '../server/lib/manager/incidents'
import { listAccess, listFacts, listSystems, systemDetail } from '../server/lib/manager/knowledge'
import { indexOf } from '../server/lib/sync'
import { NotFound, type Scope } from '../server/lib/manager/common'
import {
  incident, kbAgentFact, kbFact, registryAddress, registryAuthority, registryFingerprint, registryHost, registryPlacement, registryProduction, registryScope, readModelState, syncItem,
} from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 700)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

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

// ---- the recorded items
interface Recorded {
  registry: Array<Record<string, any>>
  kb: Array<Record<string, any>>
  roles: Record<'machine' | 'cluster' | 'unconfirmed_cluster' | 'account' | 'shop' | 'billing', string>
}
const recorded = JSON.parse(readFileSync(fileURLToPath(new URL('./fixtures/cluster-items.json', import.meta.url)), 'utf8')) as Recorded
const { machine: M, cluster: C, unconfirmed_cluster: U, account: A, shop: SHOP, billing: BILL } = recorded.roles
const NIL = '00000000-0000-0000-0000-000000000000'

interface Draft {
  device: string
  stream: 'kb' | 'registry'
  payload: Record<string, any>
}
const counters = new Map<string, number>()
/** Stores drafts as `sync_item` rows (the ids a rebuild replays) and returns them as the models see them. */
async function store(tx: any, drafts: Draft[]): Promise<ModelItem[]> {
  const out: ModelItem[] = []
  for (const d of drafts) {
    const key = `${d.device}/${d.stream}`
    const number = (counters.get(key) ?? 0) + 1
    counters.set(key, number)
    const p = d.payload
    const subject = d.stream === 'registry' ? String(p.host_id ?? p.system_id) : String(p.system_id)
    const object = d.stream === 'registry' ? (p.host_id ? (p.system_id ?? null) : null) : String(p.fact_id ?? p.document_id ?? '')
    const [row] = await tx.insert(syncItem).values({ deviceId: d.device, userId: `user-of-${d.device}`, stream: d.stream, number, sha256: 'b'.repeat(64), kind: p.kind, subject, object, payload: p }).returning()
    out.push(row as ModelItem)
  }
  return out
}
const drafts = (device: string): Draft[] => [
  ...recorded.registry.map((payload) => ({ device, stream: 'registry' as const, payload })),
  ...recorded.kb.map((payload) => ({ device, stream: 'kb' as const, payload })),
]
const reg = (device: string, kind: string, at: string, body: Record<string, unknown>): Draft => ({ device, stream: 'registry', payload: { kind, at, ...body } })
const fact = (device: string, host: string, key: string, value: unknown, at: string, id: string): Draft => ({
  device, stream: 'kb',
  payload: { kind: 'fact_added', at, system_id: NIL, fact_id: id, host_id: host, fact: { id, host_id: host, key, value, collector: 'cloud.test', command: `read ${key}`, collected_at: at, confidence: 'read' } },
})

const strip = (r: any) => JSON.stringify({ ...r, itemId: undefined, item: undefined, lastSeenItem: undefined, nameItem: undefined, kindItem: undefined, endedItem: undefined, createdItem: undefined, deletedItem: undefined, number: undefined })
const ids = [M, C, U, A]
async function rows(tx: any) {
  const of = async (table: any, column: any) => (await tx.select().from(table).where(inArray(column, ids))).map(strip).sort()
  return {
    hosts: await of(registryHost, registryHost.hostId), fingerprints: await of(registryFingerprint, registryFingerprint.hostId), addresses: await of(registryAddress, registryAddress.hostId),
    authorities: await of(registryAuthority, registryAuthority.hostId), placements: await of(registryPlacement, registryPlacement.hostId), scopes: await of(registryScope, registryScope.hostId),
    marks: await of(registryProduction, registryProduction.hostId), facts: await of(kbFact, kbFact.hostId), agentFacts: await of(kbAgentFact, kbAgentFact.hostId),
  }
}
const manager = (tx: any): Scope => ({ db: tx as Db, userId: 'user-of-manager', all: true })
const operator = (tx: any, userId: string): Scope => ({ db: tx as Db, userId, all: false })
const who = { userId: 'user-of-manager', deviceId: 'dev-reader' }

// ---- the wire: what the feeder writes is accepted and folded to the same rows in any order, also after a rebuild
const forward = await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts('dev-fx')))
  return JSON.stringify(await rows(tx))
})
const orders: Array<[string, (items: ModelItem[]) => ModelItem[][]]> = [
  ['one item per batch', (items) => items.map((x) => [x])],
  ['every item reversed, one per batch', (items) => [...items].reverse().map((x) => [x])],
  ['the knowledge-base stream before the registry', (items) => [items.filter((x) => x.stream === 'kb'), items.filter((x) => x.stream === 'registry')]],
  ['the second half first', (items) => [items.slice(Math.floor(items.length / 2)), items.slice(0, Math.floor(items.length / 2))]],
]
for (const [name, cut] of orders) {
  const other = await inRollback(async (tx) => {
    for (const batch of cut(await store(tx, drafts('dev-fx')))) await applyItems(tx, batch)
    return JSON.stringify(await rows(tx))
  })
  check(other === forward, `the rows do not depend on the order of arrival (${name})`, `${forward}\n${other}`)
}
const rebuilt = await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts('dev-fx')))
  await rebuildModels(tx as unknown as Db)
  return JSON.stringify(await rows(tx))
})
check(rebuilt === forward, 'a rebuild from the stored items gives the same rows')
const r = JSON.parse(forward) as Record<string, string[]>
const parsed = (list: string[]) => list.map((x) => JSON.parse(x))
const hostRow = (id: string) => parsed(r.hosts!).find((h) => h.hostId === id)
check(hostRow(C)?.kind === 'cluster' && hostRow(C)?.provider === 'aws' && hostRow(A)?.kind === 'cloud_account' && hostRow(U)?.kind === 'cluster' && hostRow(U)?.provider === null && hostRow(M)?.kind === 'host', 'the kind and the provider of a record come from its creation: a machine stays a host')
check(parsed(r.fingerprints!).filter((f) => f.hostId === C).every((f) => f.kind === 'k8s-cluster') && parsed(r.fingerprints!).some((f) => f.hostId === A && f.kind === 'cloud-account') && !parsed(r.fingerprints!).some((f) => f.hostId === U), 'the fingerprints of a cluster and an account are of their kinds; a cluster whose UID was not read has none')
check(parsed(r.authorities!).some((a) => a.hostId === C && a.authority === 'SHA256:fake-authority-one') && parsed(r.authorities!).some((a) => a.hostId === U), 'the certificate authorities are stored as a set')
check(!parsed(r.addresses!).some((a) => a.hostId === A) && parsed(r.addresses!).some((a) => a.hostId === C && a.address === 'api.prod-eu.example.test:6443'), 'an account has no address; a cluster has the address of its API server')
const scopeRow = (host: string, system: string) => parsed(r.scopes!).find((s) => s.hostId === host && s.systemId === system)
check(JSON.stringify(scopeRow(C, SHOP)?.namespaces) === '["shop","shop-jobs"]' && JSON.stringify(scopeRow(C, BILL)?.namespaces) === '["billing"]' && JSON.stringify(scopeRow(A, SHOP)?.tags) === '{"Project":"shop-example"}', 'the scopes of the placements are stored per record and system')
check(parsed(r.marks!).some((m) => m.hostId === C && m.systemId === NIL && m.mark === 'confirmed') && parsed(r.marks!).some((m) => m.hostId === A && m.systemId === SHOP && m.mark === 'confirmed'), 'the latest mark of a record wins over the suggestion made at its creation; a placement has its own')

// ---- the scope and the mark as they stand now; what a placement that ended leaves behind
await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts('dev-fx')))
  const placed = await placementsOf(tx as Db, [C, A, U])
  check(JSON.stringify(placed.get(C)?.map((p) => [p.systemId === SHOP ? 'shop' : 'billing', p.scope.namespaces])) === '[["shop",["shop","shop-jobs"]],["billing",["billing"]]]', 'a placement has the scope it was given')
  check(placed.get(A)?.length === 1 && placed.get(A)?.[0]?.systemId === SHOP && placed.get(A)?.[0]?.mark === 'confirmed', 'an unassigned placement is not current: only the shop remains, with its mark')
  check(placed.get(U)?.[0]?.scope.namespaces.length === 0 && Object.keys(placed.get(U)?.[0]?.scope.tags ?? {}).length === 0, 'a placement without a scope is the whole record')
  // The account is placed in the billing system again, without a scope: the scope of the ended placement does not come back.
  await applyItems(tx, await store(tx, [reg('dev-fx', 'host_assigned', '2026-12-16T11:00:00Z', { host_id: A, system_id: BILL })]))
  const again = (await placementsOf(tx as Db, [A], [BILL])).get(A)?.[0]
  check(again?.scope.regions.length === 0, 'a placement assigned again has no scope: the scope ended with the unassignment', JSON.stringify(again))
  // ... until a scope is set after it, also when that item arrives before the assignment.
  await applyItems(tx, await store(tx, [reg('dev-fx', 'placement_scope_set', '2026-12-16T11:00:01Z', { host_id: A, system_id: BILL, scope: { regions: ['us-east-1'] } })]))
  check(JSON.stringify((await placementsOf(tx as Db, [A], [BILL])).get(A)?.[0]?.scope.regions) === '["us-east-1"]', 'a scope set after the assignment counts')
})

// ---- what an item may carry into a column: named fields only, checked and cut
const s = scopeOf({
  namespaces: ['shop', 'Bad Name', 'a'.repeat(64), ...Array.from({ length: 40 }, (_, i) => `ns-${String(i).padStart(2, '0')}`)], regions: ['eu-central-1', 'x'.repeat(41)],
  tags: { Project: 'shop', ['k'.repeat(129)]: 'v', ctl: 'a\nb', Secret: `Bearer ${'A'.repeat(30)}` }, token: 'must-not-be-kept', extra: { a: 1 },
})
check(s.namespaces.length === 41 && !s.namespaces.includes('Bad Name') && !s.namespaces.includes('a'.repeat(64)), 'a scope keeps every namespace that is a Kubernetes name, however many there are')
check(JSON.stringify(s.regions) === '["eu-central-1"]' && JSON.stringify(s.tags) === '{"Project":"shop"}', 'a scope drops a region that is too long and a tag with a long key, a control character or a secret')
check(!('token' in s) && !('extra' in s), 'a scope takes the named fields only')
check(JSON.stringify(scopeOf('x')) === '{"namespaces":[],"regions":[],"tags":{},"resource_groups":[]}' && JSON.stringify(scopeOf({ namespaces: 'shop' })) === '{"namespaces":[],"regions":[],"tags":{},"resource_groups":[]}', 'a scope of the wrong shape is the whole record')
check(authorityOf('SHA256:abc') === 'SHA256:abc' && authorityOf('abc') === null && authorityOf('SHA256:') === null && authorityOf(`SHA256:${'a'.repeat(200)}`) === null && authorityOf(5) === null, 'a certificate authority is SHA256:<digest> of bounded length')
await inRollback(async (tx) => {
  const odd = [
    reg('dev-odd', 'host_created', '2026-12-16T12:00:00Z', { host_id: 'f01d0000-0000-4000-8000-0000000000d1', record_kind: 'weird', provider: 'aws', machine_name: 'odd', address: null, fingerprints: [], token: 'ignored' }),
    reg('dev-odd', 'host_created', '2026-12-16T12:00:01Z', { host_id: 'f01d0000-0000-4000-8000-0000000000d2', record_kind: 'cluster', provider: 'nowhere', machine_name: 'odd2', address: 'api.example.test:6443', fingerprints: [] }),
    reg('dev-odd', 'cluster_authority_added', '2026-12-16T12:00:02Z', { host_id: 'f01d0000-0000-4000-8000-0000000000d2', authority: 'not-a-fingerprint' }),
    reg('dev-odd', 'production_mark_set', '2026-12-16T12:00:03Z', { host_id: 'f01d0000-0000-4000-8000-0000000000d2', system_id: null, mark: 'bogus' }),
    reg('dev-odd', 'placement_scope_set', '2026-12-16T12:00:04Z', { host_id: 'f01d0000-0000-4000-8000-0000000000d2', scope: { namespaces: ['x'] } }),
  ]
  await applyItems(tx, await store(tx, odd))
  const [a] = await tx.select().from(registryHost).where(eq(registryHost.hostId, 'f01d0000-0000-4000-8000-0000000000d1'))
  const [b] = await tx.select().from(registryHost).where(eq(registryHost.hostId, 'f01d0000-0000-4000-8000-0000000000d2'))
  check(a?.kind === 'host' && a?.provider === null && b?.kind === 'cluster' && b?.provider === null, 'a kind or a provider that is not named is not taken: an unknown kind is a host')
  check((await tx.select().from(registryAuthority)).length === 0 && (await tx.select().from(registryProduction)).length === 0 && (await tx.select().from(registryScope)).length === 0, 'an authority that is not a fingerprint, a mark that is none and a scope without a system are not stored')
})
for (const kind of ['cluster_authority_added', 'placement_scope_set', 'production_mark_set', 'host_created']) {
  let ok = true
  try {
    indexOf('registry', { number: 1, sha256: 'a'.repeat(64), payload: { kind, host_id: C, system_id: SHOP } } as any)
  } catch {
    ok = false
  }
  check(ok, `the intake accepts an item of the kind ${kind}, as an older server does: it is stored and folded after the upgrade (${kind})`)
}

// ---- the filter: a system sees only its part of a record
await inRollback(async (tx) => {
  const items = await store(tx, drafts('dev-fx'))
  await applyItems(tx, items)
  await applyItems(tx, await store(tx, [
    fact('dev-fx', A, 'region[eu-central-1].resource[rds:db/shop-main].arn', 'arn:aws:rds:eu-central-1::db:shop-main', '2026-12-16T11:10:00Z', 'f01d0000-0000-4000-8000-0000000000e1'),
    fact('dev-fx', A, 'region[eu-central-1].resource[rds:db/shop-main].tags', ['Project=shop-example', 'Env=prod'], '2026-12-16T11:10:01Z', 'f01d0000-0000-4000-8000-0000000000e2'),
    fact('dev-fx', A, 'region[eu-central-1].resource[rds:db/other].arn', 'arn:aws:rds:eu-central-1::db:other', '2026-12-16T11:10:02Z', 'f01d0000-0000-4000-8000-0000000000e3'),
    fact('dev-fx', A, 'region[eu-central-1].resource[rds:db/other].tags', ['Project=another'], '2026-12-16T11:10:03Z', 'f01d0000-0000-4000-8000-0000000000e4'),
    fact('dev-fx', A, 'region[eu-central-1].resource[rds:db/untagged].arn', 'arn:aws:rds:eu-central-1::db:untagged', '2026-12-16T11:10:04Z', 'f01d0000-0000-4000-8000-0000000000e5'),
    fact('dev-fx', A, 'region[us-east-1].resource[rds:db/shop-main].arn', 'arn:aws:rds:us-east-1::db:shop-main', '2026-12-16T11:10:05Z', 'f01d0000-0000-4000-8000-0000000000e6'),
    fact('dev-fx', A, 'cloud.account', '123456789012', '2026-12-16T11:10:06Z', 'f01d0000-0000-4000-8000-0000000000e7'),
  ]))
  const keysIn = async (system: string, host: string) => {
    const d = await describe(tx as Db, who, system, {})
    return {
      facts: (d.facts.items as any[]).filter((f) => f.host_id === host).map((f) => f.key).sort(),
      agent: (d.agent_facts as any[]).filter((f) => f.host_id === host).map((f) => f.key).sort(),
      rights: (d.facts.items as any[]).find((f) => f.host_id === host && /\.rights$/.test(f.key))?.value,
      total: d.facts.total as number,
      hosts: d.hosts as any[],
    }
  }
  const shop = await keysIn(SHOP, C)
  const billing = await keysIn(BILL, C)
  check(shop.facts.length === 8 && shop.facts.every((k) => k.startsWith('access.k8s[')) && billing.facts.length === 8, 'the collected facts of a cluster (the context\'s binding) reach every system that has a placement of it', JSON.stringify(shop.facts))
  check(JSON.stringify(shop.agent) === '["k8s.version","ns[shop].purpose","owner"]' || JSON.stringify(shop.agent) === '["k8s.version","owner","ns[shop].purpose"]' || (shop.agent.includes('k8s.version') && shop.agent.includes('owner') && shop.agent.includes('ns[shop].purpose') && shop.agent.length === 3), 'the agents\' facts of the cluster: cluster-wide and its namespaces, and the placement\'s own fact', JSON.stringify(shop.agent))
  check(billing.agent.includes('ns[billing].purpose') && !billing.agent.includes('ns[shop].purpose') && !billing.agent.includes('ns[mail].purpose') && !billing.agent.includes('owner'), 'another system of the same cluster sees its own namespace, and not the first one\'s placement fact', JSON.stringify(billing.agent))
  check(shop.rights === 'shop: edit; cluster: none' && billing.rights === 'billing: view; cluster: none', 'the rights of a context are reduced to the namespaces of the scope and the whole cluster', JSON.stringify([shop.rights, billing.rights]))
  const hs = shop.hosts.find((h) => h.host_id === C)
  check(hs?.kind === 'cluster' && hs.provider === 'aws' && hs.identity === 'confirmed' && JSON.stringify(hs.scope.namespaces) === '["shop","shop-jobs"]' && hs.production.record === 'confirmed' && hs.production.confirmed === true && shop.hosts.find((h) => h.host_id === M)?.scope === null, 'the download names the kind, the provider, the identity, the scope and the mark of a record; a machine has none', JSON.stringify(hs))
  const ua = shop.hosts.find((h) => h.host_id === U)
  check(ua?.identity === 'not_confirmed' && JSON.stringify(ua.scope) === '{"namespaces":[],"regions":[],"tags":{},"resource_groups":[]}', 'a cluster whose UID was never read is "identity not confirmed", and a placement without a scope is the whole record', JSON.stringify(ua))
  const acc = await keysIn(SHOP, A)
  check(acc.facts.includes('cloud.account') && acc.facts.includes('region[eu-central-1].resource[rds:db/shop-main].arn') && !acc.facts.includes('region[us-east-1].resource[rds:db/shop-main].arn'), 'an account shows the facts of its regions and its record-wide facts', JSON.stringify(acc.facts))
  check(!acc.facts.includes('region[eu-central-1].resource[rds:db/other].arn') && !acc.facts.includes('region[eu-central-1].resource[rds:db/untagged].arn'), 'a resource shows only when its tag list holds all the tags of the scope; one without a list is hidden', JSON.stringify(acc.facts))
  const list = await listFacts(manager(tx), SHOP, { host: C }) as any
  check(list.items.every((f: any) => !/ns\[(billing|mail)\]/.test(f.key)) && list.items.some((f: any) => f.key === 'ns[shop].purpose'), 'the manager\'s fact list of a system has the same filter', JSON.stringify(list.items.map((f: any) => f.key)))
  check(list.items.filter((f: any) => /\.rights$/.test(f.key)).every((f: any) => f.value === 'shop: edit; cluster: none'), 'and the same reduction of rights')
  const detail = await systemDetail(manager(tx), SHOP, {}) as any
  const counted = (await listFacts(manager(tx), SHOP, { host: C, limit: '200' }) as any).total
  check(detail.hosts.find((h: any) => h.host_id === C)?.current_facts === (shop.facts.length) && counted >= shop.facts.length, 'the number of current facts of a record in a system leaves out what its scope does not cover', `${detail.hosts.find((h: any) => h.host_id === C)?.current_facts} ${shop.facts.length}`)
  const access = await listAccess(manager(tx), SHOP, {}) as any
  const entry = access.hosts.find((h: any) => h.host_id === C)?.entries.find((e: any) => e.protocol === 'k8s')
  check(entry?.binding?.context === 'prod-eu-admin' && entry.binding.identity === 'alice' && entry.binding.state === 'ok' && entry.binding.rights === 'shop: edit; cluster: none' && entry.address === null, 'the context of a cluster is an access entry with its binding, and the rights are reduced to the system\'s scope', JSON.stringify(entry))
  const nils = await scopesIn(tx as Db, SHOP)
  check(nils.has(C) && nils.has(A) && !nils.has(U) && !nils.has(M), 'only a record with a scope has one in a system')

  // ---- who may read what
  const everything = await listRecords(manager(tx), {}) as any
  check(everything.total === 3 && everything.items.every((i: any) => i.kind !== 'host'), 'the list of records has the clusters and the account, and no machine', JSON.stringify(everything.items.map((i: any) => i.kind)))
  const clusters = await listRecords(manager(tx), { kind: 'cluster' }) as any
  check(clusters.total === 2 && (await listRecords(manager(tx), { kind: 'cloud_account', provider: 'aws' }) as any).total === 1 && (await listRecords(manager(tx), { q: 'api.dev' }) as any).total === 1 && (await listRecords(manager(tx), { system: BILL }) as any).items.every((i: any) => i.host_id === C), 'the list filters by kind, provider, text and system')
  const c = everything.items.find((i: any) => i.host_id === C)
  check(c.identity === 'confirmed' && c.production.confirmed === true && c.placements.length === 2 && c.label === 'prod-eu' && everything.items.find((i: any) => i.host_id === U).identity === 'not_confirmed', 'an item of the list has its identity, its mark and its placements with scopes', JSON.stringify(c))
  const mine = await listRecords(operator(tx, 'user-of-dev-fx'), {}) as any
  const stranger = await listRecords(operator(tx, 'user-of-stranger'), {}) as any
  check(mine.total === 3 && stranger.total === 0, 'an operator sees the records they uploaded and none of another\'s, as for hosts', `${mine.total} ${stranger.total}`)
  // What the pages need besides: what the record is, the ways of the cores, and the counts of machines and records apart.
  const whole = await recordDetail(manager(tx), C, {}) as any
  check(c.about.version === '1.37' && everything.items.find((i: any) => i.host_id === A).about.account === '123456789012' && c.about.eks === null, 'an item says what the facts know of the record: the version of a cluster, the number of an account', JSON.stringify(c.about))
  check(whole.ways.length === 1 && whole.hidden_ways === 0 && whole.ways[0].binding.context === 'prod-eu-admin' && whole.ways[0].binding.state === 'ok' && whole.ways[0].binding.rights === 'shop: edit; billing: view; mail: view; cluster: none', 'the detail has the contexts of the cores; a manager reads their rights whole', JSON.stringify(whole.ways?.[0]?.binding))
  await applyItems(tx, await store(tx, [
    fact('dev-fx', C, 'k8s.cloud.account', '123456789012', '2026-12-16T11:11:00Z', 'f01d0000-0000-4000-8000-0000000000f1'),
    fact('dev-fx', C, 'k8s.cloud.record', A, '2026-12-16T11:11:01Z', 'f01d0000-0000-4000-8000-0000000000f2'),
    fact('dev-fx', C, 'k8s.cloud.cluster', 'prod-eu', '2026-12-16T11:11:02Z', 'f01d0000-0000-4000-8000-0000000000f3'),
    fact('dev-fx', C, 'k8s.cloud.region', 'eu-central-1', '2026-12-16T11:11:03Z', 'f01d0000-0000-4000-8000-0000000000f4'),
  ]))
  const eks = (await recordDetail(manager(tx), C, {}) as any).about.eks
  check(eks?.cluster === 'prod-eu' && eks.region === 'eu-central-1' && eks.record?.host_id === A && eks.record.label === 'shop-aws', 'an EKS cluster names its account and the record of the account', JSON.stringify(eks))
  const counts = (await listSystems(manager(tx), {}) as any).items.find((i: any) => i.system_id === NIL)
  await tx.insert((await import('../server/db/schema')).kbSystem).values({ systemId: SHOP, firstSeenAt: new Date('2026-12-16T10:00:00Z'), lastSeenAt: new Date('2026-12-16T10:00:00Z') }).onConflictDoNothing()
  const shopRow = (await listSystems(manager(tx), {}) as any).items.find((i: any) => i.system_id === SHOP)
  check(shopRow?.hosts === 0 && shopRow.records === 2 && (counts?.records ?? 0) === 0, 'the list of systems counts machines and clusters with accounts apart', JSON.stringify([shopRow, counts]))
  check(access.hosts.find((h: any) => h.host_id === C)?.kind === 'cluster', 'the ways into a system say what each record is')
  let refused = ''
  try {
    await recordDetail(operator(tx, 'user-of-stranger'), C, {})
  } catch (error) {
    refused = error instanceof NotFound ? 'not found' : String(error)
  }
  let machine = ''
  try {
    await recordDetail(manager(tx), M, {})
  } catch (error) {
    machine = error instanceof NotFound ? 'not found' : String(error)
  }
  check(refused === 'not found' && machine === 'not found', 'a record another operator uploaded and a machine are not found in the detail of a record')
  const stranger2 = { db: tx as Db, userId: 'user-of-readable', all: false }
  await tx.insert((await import('../server/db/schema')).kbSystemUser).values({ systemId: BILL, userId: 'user-of-readable' })
  const bySystem = await listRecords(stranger2, {}) as any
  check(bySystem.total === 1 && bySystem.items[0].host_id === C && bySystem.items[0].placements.length === 1 && bySystem.items[0].placements[0].system_id === BILL && bySystem.items[0].hidden_placements === 1, 'an operator who may read one system sees the records placed in it with that placement, and a count of the others they may not read', JSON.stringify(bySystem.items.map((i: any) => [i.host_id, i.placements.length, i.hidden_placements])))
  const foreign = await recordDetail(stranger2, C, {}) as any
  check(foreign.ways.length === 0 && foreign.hidden_ways === 1 && foreign.about.version === null, 'the contexts and the facts another operator uploaded are not shown; the contexts are counted', JSON.stringify([foreign.ways, foreign.hidden_ways, foreign.about]))
  // The web panels reached through a record, apart from the contexts. Two operators recorded one panel each and both the same third one, with
  // another namespace in its route; one more was retired.
  const panel = (device: string, id: string, field: string, value: unknown, n: string, host = C): Draft => ({
    device, stream: 'kb',
    payload: {
      kind: 'agent_fact_added', at: '2026-12-16T11:12:00Z', system_id: NIL, fact_id: `f01d0000-0000-4000-8000-0000000002${n}`, host_id: host,
      fact: { id: `f01d0000-0000-4000-8000-0000000002${n}`, host_id: host, subject: 'service', key: `access.web[${id}].${field}`, value, basis: 'entered in the application', protocol: 'local', session: null, author: `user:user-of-${device}`, recorded_at: '2026-12-16T11:12:00Z' },
    },
  })
  await applyItems(tx, await store(tx, [
    panel('dev-fx', 'grafana', 'url', 'http://grafana:3000/', '01'), panel('dev-fx', 'grafana', 'kubernetes', 'shop/service/grafana:3000', '02'),
    panel('dev-fx', 'argocd', 'url', 'https://argocd/', '03'), panel('dev-fx', 'argocd', 'kubernetes', 'shop/service/argocd:443', '04'),
    panel('dev-fx', 'old', 'url', 'http://old:80/', '05'), panel('dev-fx', 'old', 'retired', true, '06'),
    panel('dev-other', 'grafana', 'url', 'http://grafana:3000/', '07'), panel('dev-other', 'grafana', 'kubernetes', 'billing/service/grafana:3000', '08'),
    panel('dev-other', 'invoices', 'url', 'http://invoices:8080/', '09'), panel('dev-other', 'invoices', 'kubernetes', 'billing/service/invoices:8080', '10'),
    panel('dev-fx', 'db-admin', 'url', 'http://db-admin:5050/', '11', A), panel('dev-fx', 'db-admin', 'aws_ssm', 'i-0123456789abcdef0:5050', '12', A),
  ]))
  const idsOf = (d: any) => d.panels.map((e: any) => e.id).join()
  const panels = await recordDetail(manager(tx), C, {}) as any
  check(idsOf(panels) === 'argocd,grafana,invoices' && panels.hidden_panels === 0 && panels.panels.every((e: any) => e.protocol === 'web' && e.binding === null), 'a manager reads every web panel reached through a cluster, also those of several operators; a retired one is left out', JSON.stringify(panels.panels))
  check(panels.panels[0].kubernetes === 'shop/service/argocd:443' && panels.panels[1].conflict === true && panels.panels[1].sources.length === 4, 'with the route of each, and a route that two operators recorded differently marked as such', JSON.stringify(panels.panels))
  check(panels.ways.length === 1 && panels.ways[0].protocol === 'k8s' && panels.hidden_ways === 0, 'and no panel is among the contexts of the cores', JSON.stringify(panels.ways))
  const account = await recordDetail(manager(tx), A, {}) as any
  check(idsOf(account) === 'db-admin' && account.panels[0].aws_ssm === 'i-0123456789abcdef0:5050' && account.ways.every((e: any) => e.protocol === 'cloud'), 'a cloud account has its panels in the same way', JSON.stringify(account.panels))
  const own = await recordDetail(operator(tx, 'user-of-dev-fx'), C, {}) as any
  check(idsOf(own) === 'argocd,grafana' && own.hidden_panels === 1 && own.hidden_ways === 0, 'an operator reads the panels they uploaded, and only the number of the others', JSON.stringify([own.panels, own.hidden_panels]))
  check(own.panels[1].conflict === false && own.panels[1].sources.length === 2 && !/billing|invoices|dev-other/.test(JSON.stringify(own.panels)), 'what another operator recorded about the same panel is not in it: neither its namespace, nor a source, nor the mark of a difference', JSON.stringify(own.panels))
  const throughBilling = await recordDetail(stranger2, C, {}) as any
  check(throughBilling.panels.length === 0 && throughBilling.hidden_panels === 3 && throughBilling.hidden_ways === 1 && !/grafana|argocd|invoices/.test(JSON.stringify(throughBilling)), 'an operator who sees the cluster through one of its systems and uploaded no panel learns only how many there are', JSON.stringify([throughBilling.panels, throughBilling.hidden_panels]))
  // An operator who uploaded the context but may read only one of the two systems: the rights name no namespace of the other.
  await tx.delete((await import('../server/db/schema')).kbSystemUser).where(eq((await import('../server/db/schema')).kbSystemUser.systemId, SHOP))
  await tx.update((await import('../server/db/schema')).registrySystem).set({ createdUserId: 'user-of-another' }).where(eq((await import('../server/db/schema')).registrySystem.systemId, SHOP))
  const partly = await recordDetail(operator(tx, 'user-of-dev-fx'), C, {}) as any
  check(partly.hidden_placements === 1 && partly.ways[0].binding.rights === 'billing: view; cluster: none' && !JSON.stringify(partly.ways).includes('mail: view'), 'the rights of a context are reduced to the systems the operator may read, in the sources too', JSON.stringify(partly.ways))
  check(idsOf(partly) === 'argocd,grafana' && partly.panels[0].kubernetes === 'shop/service/argocd:443' && partly.hidden_panels === 1, 'the route of a panel they uploaded themselves stays whole, as on the page of a system', JSON.stringify(partly.panels))
})

// ---- the route of an access entry: an entry that leads outside the scope does not reach the reader, not even in part
await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts('dev-fx')))
  const field = (device: string, host: string, id: string, name: string, value: string, n: string): Draft => ({
    device, stream: 'kb',
    payload: {
      kind: 'agent_fact_added', at: '2026-12-16T11:12:00Z', system_id: NIL, fact_id: `f01d0000-0000-4000-8000-0000000003${n}`, host_id: host,
      fact: { id: `f01d0000-0000-4000-8000-0000000003${n}`, host_id: host, subject: 'service', key: `access.web[${id}].${name}`, value, basis: 'entered in the application', protocol: 'local', session: null, author: `user:user-of-${device}`, recorded_at: '2026-12-16T11:12:00Z' },
    },
  })
  await applyItems(tx, await store(tx, [
    field('dev-fx', C, 'grafana', 'url', 'http://grafana:3000/', '01'), field('dev-fx', C, 'grafana', 'kubernetes', 'shop/service/grafana:3000', '02'),
    field('dev-fx', C, 'invoices', 'url', 'http://invoices:8080/', '03'), field('dev-fx', C, 'invoices', 'label', 'Invoices', '04'), field('dev-fx', C, 'invoices', 'kubernetes', 'billing/service/invoices:8080', '05'),
    // Another account's word about a route takes nothing away.
    field('dev-other', C, 'grafana', 'kubernetes', 'mail/service/grafana:3000', '06'),
    fact('dev-fx', C, 'access.web[db].url', 'http://db:5050/', '2026-12-16T11:13:00Z', 'f01d0000-0000-4000-8000-000000000311'),
    fact('dev-fx', C, 'access.web[db].kubernetes', 'mail/pod/db-0:5050', '2026-12-16T11:13:00Z', 'f01d0000-0000-4000-8000-000000000312'),
    fact('dev-fx', A, 'region[eu-central-1].resource[ec2:instance/i-0123456789abcdef0]', 'arn:aws:ec2:eu-central-1::instance/i-0123456789abcdef0', '2026-12-16T11:13:00Z', 'f01d0000-0000-4000-8000-000000000313'),
    fact('dev-fx', A, 'region[eu-central-1].resource[ec2:instance/i-0123456789abcdef0].tags', ['Project=shop-example'], '2026-12-16T11:13:00Z', 'f01d0000-0000-4000-8000-000000000314'),
    field('dev-fx', A, 'shop-db', 'aws_ssm', 'i-0123456789abcdef0:5050', '07'), field('dev-fx', A, 'shop-db', 'url', 'http://shop-db:5050/', '08'),
    field('dev-fx', A, 'other-db', 'aws_ssm', 'i-0fedcba9876543210:5050', '09'), field('dev-fx', A, 'other-db', 'url', 'http://other-db:5050/', '10'),
  ]))
  const entries = async (userId: string, system: string) => {
    const d = await describe(tx as Db, { userId, deviceId: 'dev-reader' }, system, {})
    const keys = [...(d.facts.items as any[]), ...(d.agent_facts as any[])].map((f) => f.key as string).filter((k) => k.startsWith('access.web['))
    return { ids: [...new Set(keys.map((k) => k.slice('access.web['.length, k.indexOf(']'))))].sort().join(), keys, total: d.facts.total + d.agent_facts_total, sent: d.facts.items.length + d.agent_facts.length }
  }
  const shop = await entries('user-of-manager', SHOP)
  check(shop.ids === 'grafana,shop-db', 'a system gets the panels of its namespaces and of its resources, and no field of another: not the address, not the label', JSON.stringify(shop.keys))
  const billing = await entries('user-of-manager', BILL)
  check(billing.ids === 'invoices', 'another system of the cluster gets its own panel', JSON.stringify(billing.keys))
  check(shop.total === shop.sent, 'the totals count only what is given')
  const own = await entries('user-of-dev-fx', SHOP)
  check(own.ids === 'db,grafana,invoices,other-db,shop-db', 'the account that recorded the panels gets its own facts of them, whole', JSON.stringify(own.keys))
  await applyItems(tx, await store(tx, [reg('dev-fx', 'placement_scope_set', '2026-12-16T12:00:00Z', { host_id: C, system_id: BILL, scope: {} })]))
  check((await entries('user-of-manager', BILL)).ids === 'db,grafana,invoices', 'a system that has the whole cluster gets every panel of it')
})
const inShop = scopeOf({ regions: ['europe-west1'] })
check(routeInScope(inShop, 'gcp_iap', 'europe-west1-b/web-1:80') && !routeInScope(inShop, 'gcp_iap', 'us-east1-b/web-1:80'), 'a route through IAP is of the region of its zone')
const labelled = scopeOf({ tags: { team: 'shop' } })
const vms = new Map<string, unknown>([['region[europe-west1].resource[compute:instances/europe-west1-b/web-1].tags', ['team=shop']]])
check(routeInScope(labelled, 'gcp_iap', 'europe-west1-b/web-1:80', vms) && !routeInScope(labelled, 'gcp_iap', 'europe-west1-b/web-2:80', vms), 'with labels in the scope, only of an instance that is known to have them')
const groups = scopeOf({ resource_groups: ['rg-shop'] })
check(routeInScope(groups, 'azure_bastion', 'rg-net/bastion/RG-Shop/web:22') && !routeInScope(groups, 'azure_bastion', 'rg-shop/bastion/rg-mail/web:22') && !routeInScope(scopeOf({ resource_groups: ['rg-shop'], regions: ['westeurope'] }), 'azure_bastion', 'rg-net/bastion/rg-shop/web:22'), 'a route through a Bastion is of the group of the VM; with a location in the scope the VM must be known to be there')
const listed = new Map<string, unknown>([['region[westeurope].resource[compute:virtualMachines/web]', '/resourceGroups/rg-shop/providers/Microsoft.Compute/virtualMachines/web']])
check(routeInScope(scopeOf({ regions: ['westeurope'] }), 'azure_bastion', 'rg-net/bastion/rg-shop/web:22', listed) && !routeInScope(scopeOf({ regions: ['northeurope'] }), 'azure_bastion', 'rg-net/bastion/rg-shop/web:22', listed), 'a listed VM is of its location')

// ---- identity: records of two cores are related by evidence, never by a name
{
  const ev = (kind: 'cluster' | 'cloud_account', fingerprints: string[], addresses: string[], authorities: string[]) => ({ id: 'x', kind, fingerprints: fingerprints.map((f) => `k\u0000${f}`), addresses, authorities })
  check(relation(ev('cluster', ['u1'], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', ['u1'], ['api.b:6443'], ['SHA256:ca1']))?.relation === 'same', 'the same UID is the same cluster, also at a new address')
  check(relation(ev('cluster', ['u1'], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', ['u1'], ['api.b:6443'], ['SHA256:ca2']))?.relation === 'ambiguous', 'the same UID with another address and another authority may be a restored copy: ambiguous, nothing decided')
  check(relation(ev('cluster', ['u1'], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', ['u1'], ['api.a:6443'], ['SHA256:ca2']))?.relation === 'same', 'the same UID at the same address is the same cluster, whatever its authority')
  check(relation(ev('cluster', ['u1'], ['api.a:6443'], []), ev('cluster', ['u1'], ['api.b:6443'], ['SHA256:ca2']))?.relation === 'same', 'an authority that is not known decides nothing')
  check(relation(ev('cluster', ['u1'], ['127.0.0.1:6443'], ['SHA256:ca1']), ev('cluster', ['u1'], ['127.0.0.1:6443'], ['SHA256:ca2']))?.relation === 'ambiguous', 'a loopback address is no evidence of the same cluster: with another authority it is ambiguous')
  check(relation(ev('cluster', ['u1'], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', ['u2'], ['api.a:6443'], ['SHA256:ca1']))?.relation === 'other_uid_same_address', 'another UID at the same address is rebuilt or another cluster: never merged')
  check(relation(ev('cluster', [], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', ['u2'], ['api.a:6443'], ['SHA256:ca1']))?.relation === 'possible', 'a cluster whose UID was never read is possibly the other when address and authority agree together')
  check(relation(ev('cluster', [], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', [], ['api.a:6443'], ['SHA256:ca2'])) === null && relation(ev('cluster', [], ['api.a:6443'], ['SHA256:ca1']), ev('cluster', [], ['api.b:6443'], ['SHA256:ca1'])) === null, 'an address alone and an authority alone decide nothing')
  check(relation(ev('cluster', [], ['127.0.0.1:6443'], ['SHA256:ca1']), ev('cluster', [], ['127.0.0.1:6443'], ['SHA256:ca1'])) === null, 'a loopback address with the same authority is no evidence either')
  check(relation(ev('cloud_account', ['a1'], [], []), ev('cloud_account', ['a1'], [], []))?.relation === 'same' && relation(ev('cloud_account', ['a1'], [], []), ev('cloud_account', ['a2'], [], [])) === null, 'an account is the same when its fingerprint is the same')
  check(relation({ ...ev('cluster', ['u1'], ['api.a:6443'], []), kind: 'cluster' }, { ...ev('cluster', ['u1'], ['api.a:6443'], []), kind: 'host' }) === null, 'a cluster is never related to a machine')
  check(identityOf('cluster', [{ kind: 'ssh-host-key' }]) === 'not_confirmed' && identityOf('cluster', [{ kind: 'k8s-cluster' }]) === 'confirmed' && FINGERPRINT_RECORD_KIND['k8s-cluster'] === 'cluster', 'a fingerprint of another kind does not confirm the identity of a cluster')
  check(coversKey({ namespaces: ['a'], regions: [], tags: {}, resource_groups: [] }, 'ns[b].x', () => undefined) === false && coversKey({ namespaces: ['a'], regions: [], tags: {}, resource_groups: [] }, 'k8s.version', () => undefined) === true && coversKey({ namespaces: [], regions: ['r1'], tags: {}, resource_groups: [] }, 'ns[a].x', () => undefined) === false && coversKey({ namespaces: [], regions: [], tags: {}, resource_groups: [] }, 'ns[a].x', () => undefined) === true, 'the filter follows the application\'s: a scope names its namespaces, an empty one is everything')
  check(rightsInScope('shop: edit; mail: view; cluster: none', { namespaces: ['shop'], regions: [], tags: {}, resource_groups: [] }) === 'shop: edit; cluster: none' && rightsInScope('cluster-admin', { namespaces: ['shop'], regions: [], tags: {}, resource_groups: [] }) === 'cluster-admin', 'the reduction of rights is the application\'s')

  // The same through the database: records of two cores.
  const U1 = 'f01d0000-0000-4000-8000-0000000000a1'
  const U2 = 'f01d0000-0000-4000-8000-0000000000a2'
  const U3 = 'f01d0000-0000-4000-8000-0000000000a3'
  const U4 = 'f01d0000-0000-4000-8000-0000000000a4'
  const H1 = 'f01d0000-0000-4000-8000-0000000000a5'
  const S1 = 'f01d0000-0000-4000-8000-0000000000b1'
  const S2 = 'f01d0000-0000-4000-8000-0000000000b2'
  const fp = (kind: string, value: string) => ({ kind, algorithm: 'UID', value })
  const UID = 'SHA256:FAKEuidFAKEuidFAKEuid'
  const base: Draft[] = [
    reg('dev-a', 'host_created', '2026-12-16T10:00:00Z', { host_id: U1, record_kind: 'cluster', provider: null, machine_name: 'prod', address: 'api.a.example.test:6443', fingerprints: [fp('k8s-cluster', UID)] }),
    reg('dev-a', 'cluster_authority_added', '2026-12-16T10:00:01Z', { host_id: U1, authority: 'SHA256:ca1' }),
    reg('dev-a', 'system_created', '2026-12-16T10:00:02Z', { system_id: S1, name: 'One', prefix: 'one', area: null, created_by: 'ann' }),
    reg('dev-a', 'host_assigned', '2026-12-16T10:00:03Z', { host_id: U1, system_id: S1 }),
    // Core B: the same UID, another address and another authority; another name.
    reg('dev-b', 'host_created', '2026-12-16T10:10:00Z', { host_id: U2, record_kind: 'cluster', provider: null, machine_name: 'a completely different label', address: 'api.b.example.test:6443', fingerprints: [fp('k8s-cluster', UID)] }),
    reg('dev-b', 'cluster_authority_added', '2026-12-16T10:10:01Z', { host_id: U2, authority: 'SHA256:ca2' }),
    reg('dev-b', 'system_created', '2026-12-16T10:10:02Z', { system_id: S2, name: 'Two', prefix: 'two', area: null, created_by: 'bob' }),
    reg('dev-b', 'host_assigned', '2026-12-16T10:10:03Z', { host_id: U2, system_id: S2 }),
    // Core C: a cluster whose UID was not read, at core A's address with core A's authority.
    reg('dev-c', 'host_created', '2026-12-16T10:20:00Z', { host_id: U3, record_kind: 'cluster', provider: null, machine_name: 'prod', address: 'api.a.example.test:6443', fingerprints: [] }),
    reg('dev-c', 'cluster_authority_added', '2026-12-16T10:20:01Z', { host_id: U3, authority: 'SHA256:ca1' }),
    // Core D: at core A's address with another authority and no UID: an address alone.
    reg('dev-d', 'host_created', '2026-12-16T10:30:00Z', { host_id: U4, record_kind: 'cluster', provider: null, machine_name: 'prod', address: 'api.a.example.test:6443', fingerprints: [] }),
    reg('dev-d', 'cluster_authority_added', '2026-12-16T10:30:01Z', { host_id: U4, authority: 'SHA256:other' }),
    // A machine with the same label and a fingerprint of the same value but of the SSH kind.
    reg('dev-a', 'host_created', '2026-12-16T10:40:00Z', { host_id: H1, machine_name: 'prod', address: 'api.a.example.test:22', fingerprints: [fp('ssh-host-key', UID)] }),
    reg('dev-a', 'host_assigned', '2026-12-16T10:40:01Z', { host_id: H1, system_id: S1 }),
  ]
  await inRollback(async (tx) => {
    await applyItems(tx, await store(tx, base))
    const related = await relatedOf(manager(tx), U1)
    const rel = (id: string) => related.items.find((x) => x.host_id === id)?.relation
    check(rel(U2) === 'ambiguous' && rel(U3) === 'possible' && rel(U4) === undefined && rel(H1) === undefined, 'records of other cores: the same UID with another address and authority is ambiguous, address and authority together is possible, an address alone and a machine with the same label are not related', JSON.stringify(related))
    const fromUnread = await relatedOf(manager(tx), U3)
    check(fromUnread.items.some((x) => x.host_id === U1 && x.relation === 'possible'), 'and the other way round')
    const hiddenFrom = await relatedOf(operator(tx, 'user-of-dev-a'), U1)
    check(hiddenFrom.items.every((x) => x.host_id !== U2) && hiddenFrom.hidden >= 1, 'an operator is told how many related records they may not read, and sees none of them', JSON.stringify(hiddenFrom))
    const detail = await recordDetail(manager(tx), U1, {}) as any
    check(detail.related.length === 2 && detail.identity === 'confirmed' && (await recordDetail(manager(tx), U3, {}) as any).identity === 'not_confirmed', 'the detail of a record lists the related records and its identity')
    check(detail.related.find((x: any) => x.host_id === U2)?.label === 'a completely different label' && !!detail.related[0].last_seen_at, 'a related record has its label for the reader')

    const found = await lookup(tx as Db, parseLookup({ v: 1, fingerprints: [{ kind: 'k8s-cluster', value: UID }] }))
    const hosts = (found.systems as any[]).flatMap((x) => x.hosts)
    check(JSON.stringify(hosts.map((h) => h.host_id).sort()) === JSON.stringify([U1, U2].sort()) && hosts.every((h) => h.record_kind === 'cluster' && h.matched_by === 'fingerprint' && h.same_machine_name === null), 'a lookup by the fingerprint of a cluster finds the clusters of every system that has it, never a machine; a name proves nothing', JSON.stringify(hosts))
    const sshLook = await lookup(tx as Db, parseLookup({ v: 1, fingerprints: [{ kind: 'ssh-host-key', value: UID }], machine_name: 'prod' }))
    const sshHosts = (sshLook.systems as any[]).flatMap((x) => x.hosts)
    check(sshHosts.length === 1 && sshHosts[0].host_id === H1 && sshHosts[0].record_kind === 'host' && sshHosts[0].same_machine_name === true, 'the same value as an SSH fingerprint finds the machine only')
    const byAddress = await lookup(tx as Db, parseLookup({ v: 1, cluster: { address: 'api.a.example.test:6443', authority: 'SHA256:ca1' } }))
    const candidates = (byAddress.systems as any[]).flatMap((x) => x.hosts)
    check(candidates.length === 1 && candidates[0].host_id === U1 && candidates[0].matched_by === 'address_and_authority', 'a lookup of a cluster whose UID is unknown matches address and authority together', JSON.stringify(candidates))
    check((await lookup(tx as Db, parseLookup({ v: 1, cluster: { address: 'api.a.example.test:6443', authority: 'SHA256:nothing' } }))).systems.length === 0 && (await lookup(tx as Db, parseLookup({ v: 1, cluster: { address: '127.0.0.1:6443', authority: 'SHA256:ca1' } }))).systems.length === 0, 'neither another authority nor a loopback address finds a cluster')
    let bad = 0
    for (const body of [{ v: 1, cluster: { address: 'x' } }, { v: 1 }, { v: 1, fingerprints: [] }, { v: 1, fingerprints: [{ kind: 'dns-name', value: 'x' }] }]) {
      try {
        parseLookup(body)
      } catch (error) {
        if (error instanceof BadRequest) bad++
      }
    }
    check(bad === 4, 'a lookup that names neither a fingerprint of a known kind nor a cluster\'s address and authority is refused')

    // The names are no evidence either way: two clusters with one UID in two systems are shared whatever they are called; two machines with one key and
    // different names are clones, but two clusters never.
    const shared = (await collisionsOf(tx as Db, [S1, S2], { shared: true })).get(S1)?.shared ?? []
    check(shared.some((x) => x.host_id === U1 && x.other_host_id === U2 && x.other_system_id === S2), 'the same cluster in two systems is "also in", although its labels differ')
    const clones = await duplicateOf(manager(tx), [U1, U2, H1])
    check(clones(U1).length === 0 && clones(U2).length === 0 && clones(H1).length === 0, 'a cluster is never a clone of another, and never of a machine')
    const info = (await hostsOf(tx as Db, [U1, H1, U3]))
    check(info(U1).kind === 'cluster' && info(U3).identity === 'not_confirmed' && info(H1).identity === null && info(U1).authorities.length === 1, 'the readers say what a record is and whether its identity is confirmed')
  })
  // A fingerprint of a kind that does not fit the record is evidence of nothing: it is not shown, and it matches nothing.
  await inRollback(async (tx) => {
    await applyItems(tx, await store(tx, [
      reg('dev-a', 'host_created', '2026-12-16T10:00:00Z', { host_id: U1, record_kind: 'cluster', provider: null, machine_name: 'prod', address: 'api.a.example.test:6443', fingerprints: [fp('ssh-host-key', UID)] }),
      reg('dev-a', 'system_created', '2026-12-16T10:00:02Z', { system_id: S1, name: 'One', prefix: 'one', area: null, created_by: 'ann' }),
      reg('dev-a', 'host_assigned', '2026-12-16T10:00:03Z', { host_id: U1, system_id: S1 }),
      reg('dev-b', 'host_created', '2026-12-16T10:00:04Z', { host_id: H1, machine_name: 'prod', address: 'x.example.test:22', fingerprints: [fp('ssh-host-key', UID)] }),
      reg('dev-b', 'host_assigned', '2026-12-16T10:00:05Z', { host_id: H1, system_id: S2 }),
      reg('dev-b', 'system_created', '2026-12-16T10:00:06Z', { system_id: S2, name: 'Two', prefix: 'two', area: null, created_by: 'bob' }),
    ]))
    check((await hostsOf(tx as Db, [U1]))(U1).fingerprints.length === 0 && (await hostsOf(tx as Db, [U1]))(U1).identity === 'not_confirmed', 'a machine\'s kind of fingerprint on a cluster is not shown and does not confirm it')
    const look = await lookup(tx as Db, parseLookup({ v: 1, fingerprints: [{ kind: 'ssh-host-key', value: UID }] }))
    check((look.systems as any[]).flatMap((x) => x.hosts).every((h) => h.host_id !== U1), 'and a lookup does not find the cluster by it')
    check(((await collisionsOf(tx as Db, [S1, S2], { shared: true })).get(S1)?.shared ?? []).length === 0, 'and the cluster is not "also in" with the machine')
  })
}

// ---- held items of what was deleted meanwhile bring nothing back
for (const how of ['the deletion first', 'every item alone'] as const) {
  await inRollback(async (tx) => {
    const SD = 'f01d0000-0000-4000-8000-0000000000c1'
    const HD = 'f01d0000-0000-4000-8000-0000000000c2'
    const HK = 'f01d0000-0000-4000-8000-0000000000c3'
    const early: Draft[] = [
      reg('dev-held', 'system_created', '2026-12-16T10:00:00Z', { system_id: SD, name: 'Deleted', prefix: 'del', area: null, created_by: 'ann' }),
      reg('dev-held', 'host_created', '2026-12-16T10:00:01Z', { host_id: HK, record_kind: 'cluster', provider: null, machine_name: 'kept', address: 'api.k.example.test:6443', fingerprints: [] }),
      reg('dev-held', 'host_assigned', '2026-12-16T10:00:02Z', { host_id: HK, system_id: SD }),
      reg('dev-held', 'host_unassigned', '2026-12-16T11:00:00Z', { host_id: HK, system_id: SD }),
      reg('dev-held', 'system_deleted', '2026-12-16T11:00:01Z', { system_id: SD, deleted_by: 'ann' }),
      reg('dev-held', 'host_created', '2026-12-16T10:00:03Z', { host_id: HD, record_kind: 'cloud_account', provider: 'aws', machine_name: 'gone', address: null, fingerprints: [] }),
      reg('dev-held', 'host_unassigned', '2026-12-16T11:01:00Z', { host_id: HD, system_id: SD }),
      reg('dev-held', 'host_deleted', '2026-12-16T11:01:01Z', { host_id: HD, deleted_by: 'ann' }),
    ]
    // What a core held back before the server knew the kinds arrives after the deletions.
    const late: Draft[] = [
      reg('dev-held', 'placement_scope_set', '2026-12-16T10:30:00Z', { host_id: HK, system_id: SD, scope: { namespaces: ['shop'] } }),
      reg('dev-held', 'production_mark_set', '2026-12-16T10:30:01Z', { host_id: HK, system_id: SD, mark: 'confirmed' }),
      reg('dev-held', 'production_mark_set', '2026-12-16T10:30:02Z', { host_id: HD, system_id: null, mark: 'confirmed' }),
      reg('dev-held', 'cluster_authority_added', '2026-12-16T10:30:03Z', { host_id: HD, authority: 'SHA256:late' }),
      reg('dev-held', 'placement_scope_set', '2026-12-16T10:30:04Z', { host_id: HD, system_id: SD, scope: { regions: ['eu-central-1'] } }),
      reg('dev-held', 'host_assigned', '2026-12-16T10:30:05Z', { host_id: HD, system_id: SD }),
    ]
    const all = [...early, ...late]
    const items = await store(tx, all)
    if (how === 'every item alone') for (const item of items) await applyItems(tx, [item])
    else {
      await applyItems(tx, items.filter((x) => ['system_deleted', 'host_deleted'].includes(x.kind ?? '')))
      await applyItems(tx, items.filter((x) => !['system_deleted', 'host_deleted'].includes(x.kind ?? '')))
    }
    const scopes = await tx.select().from(registryScope).where(inArray(registryScope.hostId, [HK, HD]))
    const marks = await tx.select().from(registryProduction).where(inArray(registryProduction.hostId, [HK, HD]))
    const hosts = await tx.select().from(registryHost).where(inArray(registryHost.hostId, [HK, HD]))
    const placements = await tx.select().from(registryPlacement).where(inArray(registryPlacement.hostId, [HK, HD]))
    const authorities = await tx.select().from(registryAuthority).where(inArray(registryAuthority.hostId, [HK, HD]))
    check(scopes.length === 0 && marks.length === 0 && authorities.length === 0 && placements.length === 0, `an item held back for a deleted system or host brings no scope, mark, authority or placement back (${how})`, JSON.stringify({ scopes, marks, placements, authorities }))
    check(hosts.length === 1 && hosts[0]?.hostId === HK, `the record of a host that was not deleted stays; the deleted one is gone (${how})`, JSON.stringify(hosts.map((h: any) => h.hostId)))
    const emptied = await tx.select({ kind: syncItem.kind, payload: syncItem.payload }).from(syncItem).where(inArray(syncItem.kind, ['placement_scope_set', 'production_mark_set', 'cluster_authority_added']))
    check(emptied.length === 5 && emptied.every((x: any) => x.payload?.purged === true && !JSON.stringify(x.payload).includes('shop')), `the stored items about them are emptied (${how})`, JSON.stringify(emptied))
  })
}

// ---- what is never stored
{
  const k = (key: string, value: unknown, writer: 'agent' | 'person' | 'configuration' | 'connection' = 'configuration') => checkAccessFact(`access.k8s[prod-1].${key}`, value, writer)
  check(k('context', 'prod-eu-admin') === 'prod-eu-admin' && k('config', '~/.kube/config') === '~/.kube/config' && k('config', 'apiVersion: v1\nclusters: []') === null, 'a binding keeps the path of the configuration file, never its content')
  check(k('server', 'https://user:pw@api.example.test:6443/path?token=x#f') === 'https://api.example.test:6443/path' && k('server', 'not an address') === null, 'a server address is reduced to scheme, host, port and path')
  check(k('identity', 'arn:aws:sts::123456789012:assumed-role/Admin/alice@example.test') === 'assumed-role/Admin', 'an assumed role loses the session name, which may be a person\'s')
  check(k('rights', 'shop: edit; cluster: none') === 'shop: edit; cluster: none' && k('rights', 'shop: edit; <script>') === null && k('rights', `shop: ${'edit,'.repeat(250)}`) === null, 'rights are a short list, refused and not cut when they are not')
  check(k('state', 'ok') === 'ok' && k('state', 'whatever') === null && k('verified_at', '2026-12-16T09:00:00Z') === '2026-12-16T09:00:00Z' && k('verified_at', 'yesterday') === null, 'a state and a time have a fixed shape')
  check(k('rights', 'shop: edit', 'agent') === null && k('server', 'https://api.example.test', 'person') === null && k('retired', true, 'agent') === null && k('retired', true, 'person') === true && k('label', 'prod', 'configuration') === null, 'what only the core\'s own check can know is refused from an agent and the person; only the person retires an entry')
  check(k('token', 'x') === null && k('context', `Bearer ${'A'.repeat(30)}`) === null, 'a field that is not named is refused, and so is a value that looks like a secret')
  check(checkAccessFact('access.cloud[p-1].profile', 'shop-readonly', 'configuration') === 'shop-readonly' && checkAccessFact('access.cloud[p-1].login', 'sso', 'configuration') === 'sso' && checkAccessFact('access.cloud[p-1].login', 'password', 'configuration') === null, 'a profile of a cloud account has its fields and a fixed set of logins')
  check(checkAccessFact('access.ssh[22].context', 'x', 'agent') === null, 'a machine\'s entry has none of a binding\'s fields')
}

// ---- an incident says what its host is, to those who may read the record
await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts('dev-fx')))
  const hosts = [M, C, `host:${A}`, 'a0990000-0000-4000-8000-0000000000ff', null]
  // Uploaded by a person who may read none of these records.
  await tx.insert(incident).values(hosts.map((hostRef, i) => ({ deviceId: 'dev-kinds', incidentId: `kind-${i}`, userId: 'user-of-kinds', receivedAt: new Date(), hostRef })))
  const kinds = async (scope: Scope) => {
    const byId = new Map((await listIncidents(scope, { device: 'dev-kinds' })).items.map((r) => [r.incident_id, r.host_kind]))
    return hosts.map((_, i) => byId.get(`kind-${i}`)).join()
  }
  const all = await kinds({ db: tx, userId: 'user-of-manager', all: true })
  check(all === 'host,cluster,cloud_account,,', 'an incident says whether its host is a machine, a cluster or an account, and nothing for an unknown one', all)
  const hidden = await kinds({ db: tx, userId: 'user-of-kinds', all: false })
  check(hidden === ',,,,', 'and nothing to a reader who may not read the record', hidden)
  const one = (await incidentDetail({ db: tx, userId: 'user-of-manager', all: true }, 'dev-kinds', 'kind-1')).incident
  check(one.host_kind === 'cluster', 'the detail of an incident says it too', String(one.host_kind))
})

// ---- the upgrade: models of the version before are rebuilt, and nothing needs a manual step
await inRollback(async (tx) => {
  await applyItems(tx, await store(tx, drafts('dev-fx')))
  await tx.delete(readModelState)
  await tx.insert(readModelState).values({ name: 'sync-models', version: MODELS_VERSION - 1 })
  const before = JSON.stringify(await rows(tx))
  const n = await ensureModels(tx as unknown as Db)
  check(n !== null && n >= recorded.registry.length + recorded.kb.length, `models of version ${MODELS_VERSION - 1} are rebuilt (${n} items replayed)`)
  check(JSON.stringify(await rows(tx)) === before, 'and the rebuilt rows are the ones the intake made')
  check((await ensureModels(tx as unknown as Db)) === null, 'a second check finds them current')
})

await pool.end()
process.exit(fails > 0 ? 1 : 0)
