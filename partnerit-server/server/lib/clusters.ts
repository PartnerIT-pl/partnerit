// Kubernetes clusters and cloud accounts on the server: the placement's scope and the mark "production" as they stand now,
// the filter that shows a reader of one system only the facts of its part of a record, how records of two cores are related,
// and the manager's list and detail of the records. The folding is in server/lib/models/registry.ts.
//
// Scope (crates/kb/src/scope.rs is the specification; `coversKey` is its port). A cluster or an account is usually placed in
// several systems, each with its own part. The facts belong to the record and are stored once; everything that is about one system
// (its download, its fact list, its access entries) shows only the facts of the scope, or a reader of one system would learn the
// namespaces of another:
//  - `ns[<namespace>]...`: only a namespace of the scope;
//  - `region[<region>]...`: only a region of the scope, when the scope names regions. When it names tags,
//    `region[<region>].resource[<name>]...` also needs all of them (the list fact `...resource[<name>].tags`, `key=value`); a
//    resource without that fact is not shown, so a missing list hides too much, never too little. When it names resource groups
//    (Azure), the resource must also be in one of them (groups are alternatives, tags are all needed): the id its own fact holds
//    (`/resourceGroups/<group>/...`) or, for an AKS cluster, its `.group` fact tells the group, compared without regard to case;
//  - `access.k8s[<id>].rights`: only the parts about namespaces of the scope and the whole cluster;
//  - an access entry whose route (`kubernetes`, `aws_ssm`, `gcp_iap`, `azure_bastion`) leads outside the scope: none of its
//    facts, because an entry without its route would mislead (see `routesOutsideScope`);
//  - every other fact is about the whole record and belongs to every system of it.
// An empty scope is the whole record. A fact an agent recorded for a placement (its system is not the nil one) is not filtered.
//
// A placement's scope and mark end with its `host_unassigned`: one counts only while it is later than the placement's `ended_at`.
//
// Identity (design section 4, which `relatedOf` follows). Records of two cores are related by evidence, never by a name
// (a cluster's name is a label a person chose) and never between kinds:
//  - the same `k8s-cluster` fingerprint (the hashed UID of `kube-system`) is one cluster; but when the addresses have nothing in
//    common (a loopback address is no evidence) and both records know their certificate authorities and these have nothing in common
//    either, it may be a copy restored from a backup: `ambiguous`, and nothing is decided;
//  - a record whose UID was never read (`identity not confirmed`) is `possible` for another only when address and authority
//    agree together; the address alone decides nothing;
//  - another UID at the same address is `other_uid_same_address` (rebuilt, or the address belongs to another cluster now);
//  - an account is the same account when the `cloud-account` fingerprint is the same.
import { and, asc, count, desc, eq, getTableColumns, inArray, like, ne, or, sql, type SQL } from 'drizzle-orm'
import type { PgColumn } from 'drizzle-orm/pg-core'
import type { Db } from './db'
import { kbAgentFact, kbFact, registryAddress, registryAuthority, registryFingerprint, registryHost, registryPlacement, registryProduction, registryScope, registrySystem } from '../db/schema'
import { FINGERPRINT_RECORD_KIND, RECORD_LEVEL, isWholeRecord, scopeOf, type RecordKind, type ScopeValue } from './models/registry'
import { groupAccess, isBindingProtocol, isConnectionCollector, type AccessEntry, type AccessFactInput } from './models/access'
import { stands, statedBy } from './stated-by'
import { isRecord } from './models/util'
import { hostRecordsVisible, namesakesOf, namesOf, NotFound, own, registryVisible, type Scope } from './manager/common'
import { contains, iso, known, listParams, oneOf, pageOf, text, type Query } from './manager/params'

export type Mark = 'suggested' | 'confirmed'
export const NIL = '00000000-0000-0000-0000-000000000000'

/** One current placement of a record: its scope and its mark as they stand (both end with an unassignment). */
export interface Placed {
  systemId: string
  scope: ScopeValue
  mark: Mark | null
}

const later = (a: { at: Date; item: number }, b: { at: Date | null; item: number | null } | null) =>
  !b || b.at === null || b.item === null || a.at > b.at || (a.at.getTime() === b.at.getTime() && a.item > b.item)

const markOf = (value: string | null): Mark | null => (value === 'suggested' || value === 'confirmed' ? value : null)

/** The current placements of the records (a placement that is assigned now), with the scope and the mark each has now, by system id. */
export async function placementsOf(db: Db, hostIds: string[], systemIds?: string[]): Promise<Map<string, Placed[]>> {
  const out = new Map<string, Placed[]>()
  if (hostIds.length === 0) return out
  const p = registryPlacement
  const rows = await db
    .select({ p, s: registryScope, m: registryProduction })
    .from(p)
    .leftJoin(registryScope, and(eq(registryScope.hostId, p.hostId), eq(registryScope.systemId, p.systemId)))
    .leftJoin(registryProduction, and(eq(registryProduction.hostId, p.hostId), eq(registryProduction.systemId, p.systemId)))
    .where(and(eq(p.assigned, true), inArray(p.hostId, hostIds), systemIds ? inArray(p.systemId, systemIds) : undefined))
    .orderBy(asc(p.at), asc(p.item), asc(p.systemId))
  for (const r of rows) {
    const ended = r.p.endedAt && r.p.endedItem !== null ? { at: r.p.endedAt, item: r.p.endedItem } : null
    const scope = r.s && later(r.s, ended) ? scopeOf({ namespaces: r.s.namespaces, regions: r.s.regions, tags: r.s.tags, resource_groups: r.s.resourceGroups }) : scopeOf(null)
    const mark = r.m && later(r.m, ended) ? markOf(r.m.mark) : null
    const list = out.get(r.p.hostId) ?? out.set(r.p.hostId, []).get(r.p.hostId)!
    list.push({ systemId: r.p.systemId, scope, mark })
  }
  return out
}

/** The mark of the whole record (a person's `confirmed` counts; a suggestion has no effect), by record id. */
export async function recordMarks(db: Db, hostIds: string[]): Promise<Map<string, Mark | null>> {
  const out = new Map<string, Mark | null>()
  if (hostIds.length === 0) return out
  const rows = await db.select().from(registryProduction).where(and(eq(registryProduction.systemId, RECORD_LEVEL), inArray(registryProduction.hostId, hostIds)))
  for (const r of rows) out.set(r.hostId, markOf(r.mark))
  return out
}

/** Whether the record counts as production in a system: the whole record or the placement is confirmed. A suggestion does not count. */
export const isProduction = (record: Mark | null, placement: Mark | null | undefined): boolean => record === 'confirmed' || placement === 'confirmed'

/** The scopes of the records in one system that are not the whole record, by record id. The nil system has none. */
export async function scopesIn(db: Db, systemId: string): Promise<Map<string, ScopeValue>> {
  const out = new Map<string, ScopeValue>()
  if (systemId === NIL) return out
  const hosts = await db.select({ id: registryPlacement.hostId }).from(registryPlacement).where(and(eq(registryPlacement.assigned, true), eq(registryPlacement.systemId, systemId)))
  const placed = await placementsOf(db, hosts.map((h) => h.id), [systemId])
  for (const [hostId, list] of placed) {
    const scope = list.find((x) => x.systemId === systemId)?.scope
    if (scope && !isWholeRecord(scope)) out.set(hostId, scope)
  }
  return out
}

// ---- the filter of facts

/** `ns[<namespace>].rest` and `region[<region>].rest` as a scope divides them: the family and the index; null for any other key. */
export function divided(key: string): { base: 'ns' | 'region'; index: string; rest: string } | null {
  for (const base of ['ns', 'region'] as const) {
    if (!key.startsWith(`${base}[`)) continue
    const close = key.indexOf(']', base.length + 1)
    if (close < 0) continue
    const rest = key.slice(close + 1)
    return { base, index: key.slice(base.length + 1, close), rest: rest.startsWith('.') ? rest.slice(1) : rest }
  }
  return null
}

/** The key up to the end of the resource's name for `region[<r>].resource[<name>]...`, and null for any other key. */
export function resourcePrefix(key: string): string | null {
  const d = divided(key)
  if (!d || d.base !== 'region' || !d.rest.startsWith('resource[')) return null
  const end = d.rest.indexOf(']', 'resource['.length)
  if (end < 0) return null
  const field = d.rest.slice(end + 1)
  return key.slice(0, key.length - field.length)
}

const hasTags = (list: unknown, scope: ScopeValue): boolean =>
  Array.isArray(list) && Object.entries(scope.tags).every(([k, v]) => list.some((h) => h === `${k}=${v}`))

/** The resource group of a stored resource fact (`/resourceGroups/rg-shop/providers/...`), or null. */
const groupOfId = (id: unknown): string | null => (typeof id === 'string' ? (/^\/resourceGroups\/([^/]+)/i.exec(id)?.[1] ?? null) : null)

/** Whether the resource group is one of the scope's (without regard to case). */
const inGroups = (group: string | null, scope: ScopeValue): boolean => group !== null && scope.resource_groups.some((g) => g.toLowerCase() === group.toLowerCase())

/**
 * Whether a fact of the record belongs to the scope (the port of `covers`). `tagsOf` gives the list fact `<resource>.tags` of the
 * record, or undefined when there is none.
 */
export function coversKey(scope: ScopeValue, key: string, tagsOf: (key: string) => unknown, valueOf: (key: string) => unknown = () => undefined): boolean {
  if (isWholeRecord(scope)) return true
  const d = divided(key)
  if (!d) return !key.startsWith('ns[') && !key.startsWith('region[')
  if (d.base === 'ns') return scope.namespaces.includes(d.index)
  if (scope.regions.length > 0 && !scope.regions.includes(d.index)) return false
  const resource = resourcePrefix(key)
  if (resource === null) return true
  if (scope.resource_groups.length > 0 && !inGroups(groupOfId(valueOf(resource)) ?? (typeof valueOf(`${resource}.group`) === 'string' ? (valueOf(`${resource}.group`) as string) : null), scope)) return false
  if (Object.keys(scope.tags).length > 0) return hasTags(tagsOf(`${resource}.tags`), scope)
  return true
}

/** The rights of a binding (`shop: edit; mail: view; cluster: none`) without the namespaces outside the scope. */
export function rightsInScope(rights: string, scope: ScopeValue): string {
  if (isWholeRecord(scope)) return rights
  return rights
    .split(';')
    .map((p) => p.trim())
    .filter((p) => {
      const i = p.indexOf(':')
      return i < 0 || p.slice(0, i) === 'cluster' || scope.namespaces.includes(p.slice(0, i))
    })
    .join('; ')
}

/** The value of `access.k8s[<id>].rights` reduced to the scope; any other value as it is. */
export function valueInScope(key: string, value: unknown, scope: ScopeValue | undefined): unknown {
  if (!scope || typeof value !== 'string' || !/^access\.k8s\[[a-z0-9-]{1,32}\]\.rights$/.test(key)) return value
  return rightsInScope(value, scope)
}

const NS_OF = (k: PgColumn) => sql`coalesce(substring(${k} from '^ns\\[([^\\]]*)\\]'), '')`
const REGION_OF = (k: PgColumn) => sql`coalesce(substring(${k} from '^region\\[([^\\]]*)\\]'), '')`
const RESOURCE_OF = (k: PgColumn) => sql`substring(${k} from '^(region\\[[^\\]]*\\]\\.resource\\[[^\\]]*\\])')`
const notIn = (value: SQL, list: string[]): SQL => (list.length === 0 ? sql`true` : sql`${value} not in (${sql.join(list.map((v) => sql`${v}`), sql`, `)})`)

/** The current resource facts (`region[<r>].resource[...]`) of each record, by key, as the first reporter of the record or of the system states them. */
async function resourceFactsOf(db: Db, hostIds: string[], systemId: string): Promise<Map<string, Map<string, unknown>>> {
  const out = new Map<string, Map<string, unknown>>()
  if (hostIds.length === 0) return out
  const rows = await db
    .selectDistinctOn([kbFact.hostId, kbFact.key], { hostId: kbFact.hostId, key: kbFact.key, value: kbFact.value, goneAt: kbFact.goneAt })
    .from(kbFact)
    .where(and(inArray(kbFact.hostId, hostIds), like(kbFact.key, 'region[%.resource[%'), statedBy(kbFact.userId, kbFact.hostId, systemId)))
    .orderBy(kbFact.hostId, kbFact.key, desc(kbFact.collectedAt), desc(kbFact.itemId))
  for (const r of rows) {
    if (r.goneAt !== null) continue
    ;(out.get(r.hostId) ?? out.set(r.hostId, new Map()).get(r.hostId)!).set(r.key, isRecord(r.value) ? r.value.v : null)
  }
  return out
}

/**
 * For each record with tags or resource groups in its scope: the resources (`region[<r>].resource[<name>]`) that belong to it: in
 * one of the groups, when it names some, and with all the tags, when it names some. By the facts of the first reporter of the record or of
 * the system alone: anybody else's word about a resource does not put it into the scope or take it out.
 */
async function coveredResources(db: Db, scopes: Map<string, ScopeValue>, systemId: string): Promise<Map<string, string[]>> {
  const wanted = [...scopes].filter(([, s]) => Object.keys(s.tags).length > 0 || s.resource_groups.length > 0)
  const out = new Map<string, string[]>()
  if (wanted.length === 0) return out
  const scopeOfHost = new Map(wanted)
  const byHost = await resourceFactsOf(db, [...scopeOfHost.keys()], systemId)
  for (const [hostId, facts] of byHost) {
    const scope = scopeOfHost.get(hostId)!
    const resources = new Set<string>()
    for (const key of facts.keys()) {
      const resource = resourcePrefix(key)
      if (resource !== null) resources.add(resource)
    }
    for (const resource of resources) {
      if (coversKey(scope, resource, (k) => facts.get(k), (k) => facts.get(k))) (out.get(hostId) ?? out.set(hostId, []).get(hostId)!).push(resource)
    }
  }
  return out
}

/**
 * The condition "this fact is outside the scope of its record's placement": true for a fact of a record in `scopes` (record id to its
 * scope in the system the reader looks at, `systemId`) that `coversKey` does not cover. Records not in `scopes` (whole record) are never hidden.
 * `undefined` when nothing can be hidden. Use it as `not(...)`.
 */
export async function outsideScope(db: Db, scopes: Map<string, ScopeValue>, systemId: string, hostColumn: PgColumn, keyColumn: PgColumn): Promise<SQL | undefined> {
  if (scopes.size === 0) return undefined
  const covered = await coveredResources(db, scopes, systemId)
  const per: SQL[] = []
  for (const [hostId, scope] of scopes) {
    const parts: SQL[] = [sql`(${keyColumn} like 'ns[%' and ${notIn(NS_OF(keyColumn), scope.namespaces)})`]
    if (scope.regions.length > 0) parts.push(sql`(${keyColumn} like 'region[%' and ${notIn(REGION_OF(keyColumn), scope.regions)})`)
    if (Object.keys(scope.tags).length > 0 || scope.resource_groups.length > 0) {
      const resource = RESOURCE_OF(keyColumn)
      const ok = covered.get(hostId) ?? []
      parts.push(sql`(${resource} is not null and ${notIn(resource, ok)})`)
    }
    per.push(sql`(${hostColumn} = ${hostId} and (${sql.join(parts, sql` or `)}))`)
  }
  return sql`(${sql.join(per, sql` or `)})`
}

// ---- the route of an access entry

/** `access.<protocol>[<id>].` (the entry) and the field of its route. */
const ROUTE_KEY = /^(access\.[a-z][a-z0-9-]*\[[a-z0-9-]{1,32}\]\.)(kubernetes|aws_ssm|gcp_iap|azure_bastion)$/
const ROUTE_KEY_SQL = '^access\\.[a-z][a-z0-9-]*\\[[a-z0-9-]+\\]\\.(kubernetes|aws_ssm|gcp_iap|azure_bastion)$'

/**
 * Whether the target of a route (the port of `route_covered` in crates/kb/src/scope.rs) belongs to the scope. `resources` are the
 * resource facts of the record. What cannot be told does not belong: a missing fact hides too much, never too little.
 *  - `kubernetes` (`<namespace>/service|pod/<name>:<port>`): the namespace;
 *  - `gcp_iap` (`<zone>/<instance>:<port>`): the region of the zone, and the labels of the instance when the scope names tags;
 *  - `aws_ssm` (`<instance>[/<host>]:<port>`): the text names no region, so the instance must be among the resources of the account
 *    that the scope covers. With a scope of regions alone an instance without tags is not among them and its panel is left out;
 *  - `azure_bastion` (`<group>/<bastion>/<VM group>/<VM>:<port>`): the VM's resource group, and its location and tags when the
 *    scope names them. The bastion may stand in a group of its own: it is the way, not what is reached.
 */
export function routeInScope(scope: ScopeValue, field: string, route: string, resources: Map<string, unknown> = new Map()): boolean {
  if (isWholeRecord(scope)) return true
  const path = route.slice(0, route.lastIndexOf(':'))
  const covered = (key: string) => coversKey(scope, key, (k) => resources.get(k), (k) => resources.get(k))
  const named = (...names: string[]) => [...resources.keys()].filter((key) => names.some((name) => key.toLowerCase().endsWith(`.resource[${name.toLowerCase()}]`)))
  switch (field) {
    case 'kubernetes':
      return scope.namespaces.includes(path.split('/')[0]!)
    case 'gcp_iap': {
      const [zone = '', instance = ''] = path.split('/')
      return covered(`region[${zone.slice(0, zone.lastIndexOf('-'))}].resource[compute:instances/${zone}/${instance}]`)
    }
    case 'aws_ssm': {
      const instance = path.split('/')[0]!
      return named(`ec2:instance/${instance}`, `ssm:managed-instance/${instance}`).some(covered)
    }
    case 'azure_bastion': {
      const [, , group = '', vm = ''] = path.split('/')
      const known = named(`compute:virtualMachines/${vm}`).filter((key) => groupOfId(resources.get(key))?.toLowerCase() === group.toLowerCase())
      if (known.length > 0) return known.some(covered)
      // A VM that no collection listed: its group is in the text, its location and tags are not known.
      return scope.regions.length === 0 && Object.keys(scope.tags).length === 0 && inGroups(group, scope)
    }
    default:
      return false
  }
}

/**
 * The facts of the access entries that must not reach `readerId` in the system `systemId`: those of an entry whose route, as
 * the first reporter of the record or of the system states it, leads outside the record's scope there. Left out whole (address,
 * label, account and every other field), because an entry without its route would mislead. The reader's own facts stay, and a
 * route recorded for this placement itself is not looked at, as no fact of a placement is filtered. Another account's word about
 * a route takes nothing away. The conditions are true for the facts to hide, one for `kb_fact` and one for `kb_agent_fact`;
 * `undefined` when nothing is hidden.
 */
export async function routesOutsideScope(db: Db, scopes: Map<string, ScopeValue>, systemId: string, readerId: string): Promise<{ facts: SQL; agentFacts: SQL } | undefined> {
  const ids = [...scopes.keys()]
  if (ids.length === 0) return undefined
  const [collected, recorded] = await Promise.all([
    db.selectDistinctOn([kbFact.hostId, kbFact.key], { hostId: kbFact.hostId, key: kbFact.key, value: kbFact.value, goneAt: kbFact.goneAt }).from(kbFact)
      .where(and(inArray(kbFact.hostId, ids), sql`${kbFact.key} ~ ${ROUTE_KEY_SQL}`, statedBy(kbFact.userId, kbFact.hostId, systemId)))
      .orderBy(kbFact.hostId, kbFact.key, desc(kbFact.collectedAt), desc(kbFact.itemId)),
    db.selectDistinctOn([kbAgentFact.hostId, kbAgentFact.key, kbAgentFact.person], { hostId: kbAgentFact.hostId, key: kbAgentFact.key, value: kbAgentFact.value }).from(kbAgentFact)
      .where(and(inArray(kbAgentFact.hostId, ids), sql`${kbAgentFact.key} ~ ${ROUTE_KEY_SQL}`, eq(kbAgentFact.systemId, NIL), statedBy(kbAgentFact.userId, kbAgentFact.hostId, systemId), stands(systemId, null)))
      .orderBy(kbAgentFact.hostId, kbAgentFact.key, kbAgentFact.person, desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId)),
  ])
  const routes = [...collected.filter((f) => f.goneAt === null), ...recorded]
  if (routes.length === 0) return undefined
  const resources = await resourceFactsOf(db, [...new Set(routes.map((r) => r.hostId))], systemId)
  const hidden = new Map<string, Set<string>>()
  for (const r of routes) {
    const [, entry, field] = ROUTE_KEY.exec(r.key) ?? []
    const value = isRecord(r.value) ? r.value.v : null
    if (!entry || !field || typeof value !== 'string' || routeInScope(scopes.get(r.hostId)!, field, value, resources.get(r.hostId))) continue
    ;(hidden.get(r.hostId) ?? hidden.set(r.hostId, new Set()).get(r.hostId)!).add(entry)
  }
  if (hidden.size === 0) return undefined
  const ofEntries = (hostColumn: PgColumn, keyColumn: PgColumn) =>
    or(...[...hidden].map(([hostId, entries]) => and(eq(hostColumn, hostId), or(...[...entries].map((entry) => sql`starts_with(${keyColumn}, ${entry})`)))))!
  return {
    facts: and(ne(kbFact.userId, readerId), ofEntries(kbFact.hostId, kbFact.key))!,
    agentFacts: and(ne(kbAgentFact.userId, readerId), ofEntries(kbAgentFact.hostId, kbAgentFact.key))!,
  }
}

// ---- identity

const loopback = (address: string): boolean => {
  const host = address.startsWith('[') ? address.slice(1, address.indexOf(']')) : address.replace(/:\d+(\/.*)?$/, '').replace(/\/.*$/, '')
  return host === 'localhost' || host === '::1' || /^127\./.test(host)
}

export type Relation = 'same' | 'ambiguous' | 'possible' | 'other_uid_same_address'

export interface RelatedRecord {
  host_id: string
  kind: RecordKind
  /** The label a person or an agent chose, for the reader only: never evidence. */
  label: string | null
  last_seen_at: string | null
  relation: Relation
  /** What the relation rests on: `fingerprint`, `address`, `authority`. Never a name. */
  evidence: string[]
}

interface Evidence {
  id: string
  kind: RecordKind
  fingerprints: string[]
  addresses: string[]
  authorities: string[]
}

async function evidenceOf(db: Db, ids: string[]): Promise<Map<string, Evidence>> {
  const out = new Map<string, Evidence>()
  if (ids.length === 0) return out
  const [hosts, fingerprints, addresses, authorities] = await Promise.all([
    db.select({ id: registryHost.hostId, kind: registryHost.kind }).from(registryHost).where(inArray(registryHost.hostId, ids)),
    db.select().from(registryFingerprint).where(inArray(registryFingerprint.hostId, ids)),
    db.select().from(registryAddress).where(inArray(registryAddress.hostId, ids)),
    db.select().from(registryAuthority).where(inArray(registryAuthority.hostId, ids)),
  ])
  for (const h of hosts) out.set(h.id, { id: h.id, kind: (h.kind as RecordKind) ?? 'host', fingerprints: [], addresses: [], authorities: [] })
  for (const f of fingerprints) {
    const e = out.get(f.hostId)
    // Only a fingerprint that fits the kind of record is evidence: a cluster is never matched with a machine or an account.
    if (e && FINGERPRINT_RECORD_KIND[f.kind] === e.kind) e.fingerprints.push(`${f.kind}\u0000${f.value}`)
  }
  for (const a of addresses) out.get(a.hostId)?.addresses.push(a.address)
  for (const a of authorities) out.get(a.hostId)?.authorities.push(a.authority)
  return out
}

const common = (a: string[], b: string[]): string[] => a.filter((x) => b.includes(x))

/** How record `b` relates to record `a` (both of one kind), by the evidence of the design; null when they are not related. */
export function relation(a: Evidence, b: Evidence): { relation: Relation; evidence: string[] } | null {
  if (a.kind !== b.kind || a.kind === 'host') return null
  const sharedUid = common(a.fingerprints, b.fingerprints)
  if (a.kind === 'cloud_account') return sharedUid.length > 0 ? { relation: 'same', evidence: ['fingerprint'] } : null
  const places = (e: Evidence) => e.addresses.filter((x) => !loopback(x))
  const sharedAddress = common(places(a), places(b))
  const sharedAuthority = common(a.authorities, b.authorities)
  if (sharedUid.length > 0) {
    const other = a.authorities.length > 0 && b.authorities.length > 0 && sharedAuthority.length === 0
    return other && sharedAddress.length === 0 ? { relation: 'ambiguous', evidence: ['fingerprint'] } : { relation: 'same', evidence: ['fingerprint', ...(sharedAddress.length ? ['address'] : []), ...(sharedAuthority.length ? ['authority'] : [])] }
  }
  if (a.fingerprints.length === 0 || b.fingerprints.length === 0) {
    // Identity not confirmed on a side: address and authority together, and neither alone.
    return sharedAddress.length > 0 && sharedAuthority.length > 0 ? { relation: 'possible', evidence: ['address', 'authority'] } : null
  }
  return sharedAddress.length > 0 ? { relation: 'other_uid_same_address', evidence: ['address'] } : null
}

/** The records related to `hostId` that the caller may read, and how many more exist that they may not. */
export async function relatedOf(scope: Scope, hostId: string): Promise<{ items: RelatedRecord[]; hidden: number }> {
  const db = scope.db
  const me = (await evidenceOf(db, [hostId])).get(hostId)
  if (!me || me.kind === 'host') return { items: [], hidden: 0 }
  const uids = me.fingerprints.map((f) => f.split('\u0000')[1]!)
  const places = me.addresses.filter((x) => !loopback(x))
  const candidates = new Set<string>()
  const kinds = me.kind === 'cluster' ? 'k8s-cluster' : 'cloud-account'
  if (uids.length > 0) {
    for (const r of await db.select({ id: registryFingerprint.hostId }).from(registryFingerprint).where(and(eq(registryFingerprint.kind, kinds), inArray(registryFingerprint.value, uids)))) candidates.add(r.id)
  }
  if (me.kind === 'cluster' && places.length > 0) {
    for (const r of await db.select({ id: registryAddress.hostId }).from(registryAddress).where(inArray(registryAddress.address, places))) candidates.add(r.id)
  }
  candidates.delete(hostId)
  const others = await evidenceOf(db, [...candidates].sort().slice(0, 200))
  const related: RelatedRecord[] = []
  for (const e of [...others.values()].sort((x, y) => (x.id < y.id ? -1 : 1))) {
    const r = relation(me, e)
    if (r) related.push({ host_id: e.id, kind: e.kind, label: null, last_seen_at: null, relation: r.relation, evidence: r.evidence })
  }
  const readable = new Map(
    related.length === 0
      ? []
      : (await db.select().from(registryHost).where(and(inArray(registryHost.hostId, related.map((r) => r.host_id)), hostRecordsVisible(scope)))).map((r) => [r.hostId, r]),
  )
  return {
    items: related.flatMap((r) => {
      const row = readable.get(r.host_id)
      return row ? [{ ...r, label: row.givenName ?? row.machineName, last_seen_at: iso(row.lastSeenAt) }] : []
    }),
    hidden: related.filter((r) => !readable.has(r.host_id)).length,
  }
}

// ---- the manager's list and detail

const RECORD_SORTS = ['last_seen_at', 'first_seen_at', 'name'] as const
const NON_HOST: RecordKind[] = ['cluster', 'cloud_account']

/**
 * What the readers say about the identity of a record: `confirmed` when it has a fingerprint of its kind (the UID of a cluster, the id of
 * an account), else `not_confirmed` (a cluster whose UID could not be read: it matches only by address and authority together).
 */
export const identityOf = (kind: RecordKind, fingerprints: Array<{ kind: string }>): 'confirmed' | 'not_confirmed' =>
  fingerprints.some((f) => FINGERPRINT_RECORD_KIND[f.kind] === kind) ? 'confirmed' : 'not_confirmed'

/** The facts about a whole record that say what it is, none of them part of a scope. */
const ABOUT_KEYS = [
  'k8s.version', 'k8s.distribution', 'k8s.ns.count', 'k8s.cloud.account', 'k8s.cloud.record', 'k8s.cloud.cluster', 'k8s.cloud.region', 'k8s.cloud.service', 'cloud.account', 'cloud.partition', 'cloud.alias', 'cloud.tenant',
] as const

/** What the facts say a record is; null where nobody read it or where the caller may not read the fact. */
export interface RecordAbout {
  version: string | null
  distribution: string | null
  /** How many namespaces the cluster has (their names are kept only for the systems' parts). */
  namespaces: string | null
  account: string | null
  partition: string | null
  alias: string | null
  /** For an EKS or AKS cluster: the account it runs in, and the record of that account when the caller may read it. */
  eks: { account: string | null; cluster: string | null; region: string | null; /** `aks` for an AKS cluster, `gke` for a GKE one; absent or `eks` for an EKS one. */ service: string | null; record: { host_id: string; label: string | null } | null } | null
}

const valueOf = (value: unknown): unknown => (isRecord(value) ? (value.v ?? null) : null)

/** `RecordAbout` of the records: the collector's current fact, else an agent's about the whole record (the caller's own uploads for an operator). */
async function aboutOf(scope: Scope, hostIds: string[]): Promise<(hostId: string) => RecordAbout> {
  const keys = [...ABOUT_KEYS]
  const [collected, recorded] = hostIds.length
    ? await Promise.all([
      scope.db.selectDistinctOn([kbFact.hostId, kbFact.key], getTableColumns(kbFact)).from(kbFact)
        .where(and(inArray(kbFact.hostId, hostIds), inArray(kbFact.key, keys), own(scope, kbFact.userId))).orderBy(kbFact.hostId, kbFact.key, desc(kbFact.collectedAt), desc(kbFact.itemId)),
      scope.db.selectDistinctOn([kbAgentFact.hostId, kbAgentFact.key], getTableColumns(kbAgentFact)).from(kbAgentFact)
        .where(and(inArray(kbAgentFact.hostId, hostIds), inArray(kbAgentFact.key, keys), eq(kbAgentFact.systemId, NIL), own(scope, kbAgentFact.userId), stands(null, scope.all ? null : scope.userId)))
        .orderBy(kbAgentFact.hostId, kbAgentFact.key, desc(kbAgentFact.person), desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId)),
    ])
    : [[], []]
  const values = new Map<string, unknown>()
  for (const f of recorded) values.set(`${f.hostId}\u0000${f.key}`, valueOf(f.value))
  for (const f of collected) if (f.goneAt === null) values.set(`${f.hostId}\u0000${f.key}`, valueOf(f.value))
  const said = (id: string, key: (typeof ABOUT_KEYS)[number]): string | null => {
    const v = values.get(`${id}\u0000${key}`)
    return typeof v === 'string' || typeof v === 'number' ? String(v) : null
  }
  const accounts = [...new Set(hostIds.map((id) => said(id, 'k8s.cloud.record')).filter((x): x is string => x !== null))]
  const rows = accounts.length ? await scope.db.select().from(registryHost).where(and(inArray(registryHost.hostId, accounts), eq(registryHost.kind, 'cloud_account'), hostRecordsVisible(scope))) : []
  const readable = new Map(rows.map((r) => [r.hostId, { host_id: r.hostId, label: r.givenName ?? r.machineName }]))
  return (id) => {
    const eks = { account: said(id, 'k8s.cloud.account'), cluster: said(id, 'k8s.cloud.cluster'), region: said(id, 'k8s.cloud.region'), service: said(id, 'k8s.cloud.service') }
    return {
      version: said(id, 'k8s.version'), distribution: said(id, 'k8s.distribution'), namespaces: said(id, 'k8s.ns.count'),
      account: said(id, 'cloud.account'), partition: said(id, 'cloud.partition'), alias: said(id, 'cloud.alias'),
      eks: eks.account || eks.cluster ? { ...eks, record: readable.get(said(id, 'k8s.cloud.record') ?? '') ?? null } : null,
    }
  }
}

/**
 * The access entries of a record: `ways`, the contexts (or profiles) with which cores reach it (the protocols `k8s` and `cloud`), and
 * `panels`, the web panels reached through it (`web`); of each, how many more exist that the caller may not read. The rule of
 * `listAccess`: a manager reads all, an operator what they uploaded, and a retired entry is left out. The rights of a context name
 * namespaces of the whole cluster: an operator sees those of the systems they may read, and the cluster as a whole. The route of a
 * panel stays whole, as in `listAccess`: it names the one namespace that the operator's own upload named, and the word of another
 * account about the same panel is not in their answer, not even as a value that differs.
 */
async function accessOf(scope: Scope, hostId: string, readable: ScopeValue[], hiddenPlacements: number): Promise<Record<'ways' | 'panels', { items: AccessEntry[]; hidden: number }>> {
  const family = (column: PgColumn) => or(like(column, 'access.k8s[%'), like(column, 'access.cloud[%'), like(column, 'access.web[%'))
  const [collected, recorded] = await Promise.all([
    scope.db.selectDistinctOn([kbFact.key, kbFact.userId], getTableColumns(kbFact)).from(kbFact)
      .where(and(eq(kbFact.hostId, hostId), family(kbFact.key))).orderBy(kbFact.key, kbFact.userId, desc(kbFact.collectedAt), desc(kbFact.itemId)),
    scope.db.selectDistinctOn([kbAgentFact.key, kbAgentFact.person, kbAgentFact.userId], getTableColumns(kbAgentFact)).from(kbAgentFact)
      .where(and(eq(kbAgentFact.hostId, hostId), family(kbAgentFact.key), stands(null, scope.all ? null : scope.userId))).orderBy(kbAgentFact.key, kbAgentFact.person, kbAgentFact.userId, desc(kbAgentFact.recordedAt), desc(kbAgentFact.itemId)),
  ])
  // No namespace has an empty name: that scope leaves the rights in the cluster as a whole.
  const part: ScopeValue | undefined = scope.all || readable.some(isWholeRecord) || (readable.length === 0 && hiddenPlacements === 0)
    ? undefined
    : { namespaces: ['', ...readable.flatMap((s) => s.namespaces)], regions: [], tags: {}, resource_groups: [] }
  const mine = (userId: string) => scope.all || userId === scope.userId
  const input = (all: boolean): AccessFactInput[] => {
    // Of one key the latest collected fact counts, whoever uploaded it, as in `listAccess`.
    const latest = new Map<string, (typeof collected)[number]>()
    for (const f of collected) {
      if (!all && !mine(f.userId)) continue
      const known = latest.get(f.key)
      if (!known || f.collectedAt > known.collectedAt || (f.collectedAt.getTime() === known.collectedAt.getTime() && f.itemId > known.itemId)) latest.set(f.key, f)
    }
    return [
      ...[...latest.values()].map((f): AccessFactInput => ({
        key: f.key, value: valueInScope(f.key, valueOf(f.value), part), kind: isConnectionCollector(f.collector) ? 'connection' : 'configuration', at: f.collectedAt, basis: f.command, confidence: f.confidence,
        factId: f.factId, author: null, goneAt: f.goneAt,
      })),
      ...recorded.filter((f) => all || mine(f.userId)).map((f): AccessFactInput => ({
        key: f.key, value: valueInScope(f.key, valueOf(f.value), part), kind: f.person ? 'person' : 'agent', at: f.recordedAt, basis: f.basis, confidence: null, factId: f.factId, author: f.author, goneAt: null,
      })),
    ]
  }
  const read = groupAccess(input(false))
  const all = scope.all ? read : groupAccess(input(true))
  const ofFamily = (belongs: (entry: AccessEntry) => boolean) => {
    const items = read.filter(belongs)
    return { items, hidden: Math.max(0, all.filter(belongs).length - items.length) }
  }
  return { ways: ofFamily((entry) => isBindingProtocol(entry.protocol)), panels: ofFamily((entry) => entry.protocol === 'web') }
}

/** The records of the caller's view as rows with the systems they may read (see `listRecords`). */
async function present(scope: Scope, rows: Array<typeof registryHost.$inferSelect>) {
  const db = scope.db
  const ids = rows.map((r) => r.hostId)
  const [addresses, fingerprints, authorities, placed, marks] = ids.length
    ? await Promise.all([
      db.select().from(registryAddress).where(inArray(registryAddress.hostId, ids)).orderBy(desc(registryAddress.lastSeenAt), asc(registryAddress.address)),
      db.select().from(registryFingerprint).where(inArray(registryFingerprint.hostId, ids)).orderBy(asc(registryFingerprint.kind), asc(registryFingerprint.value)),
      db.select().from(registryAuthority).where(inArray(registryAuthority.hostId, ids)).orderBy(asc(registryAuthority.authority)),
      placementsOf(db, ids),
      recordMarks(db, ids),
    ])
    : [[], [], [], new Map<string, Placed[]>(), new Map<string, Mark | null>()]
  const systemIds = [...new Set([...placed.values()].flat().map((p) => p.systemId))]
  const [systems, visible] = systemIds.length
    ? await Promise.all([
      db.select().from(registrySystem).where(inArray(registrySystem.systemId, systemIds)),
      db.select({ id: registrySystem.systemId }).from(registrySystem).where(and(inArray(registrySystem.systemId, systemIds), registryVisible(scope))),
    ])
    : [[], []]
  const named = new Map(systems.map((s) => [s.systemId, s]))
  const mayRead = new Set(visible.map((v) => v.id))
  const namesakes = await namesakesOf(scope, mayRead)
  const [who, about] = await Promise.all([namesOf(db, rows.map((r) => r.lastSeenUserId), rows.map((r) => r.lastSeenDeviceId)), aboutOf(scope, ids)])
  return rows.map((r) => {
    const kind = r.kind as RecordKind
    const mine = placed.get(r.hostId) ?? []
    const record = marks.get(r.hostId) ?? null
    const fps = fingerprints.filter((f) => f.hostId === r.hostId && FINGERPRINT_RECORD_KIND[f.kind] === kind)
    return {
      host_id: r.hostId,
      kind,
      provider: r.provider,
      // The label a person or an agent chose. It is no evidence of identity.
      label: r.givenName ?? r.machineName,
      machine_name: r.machineName,
      given_name: r.givenName,
      identity: identityOf(kind, fps),
      about: about(r.hostId),
      addresses: addresses.filter((a) => a.hostId === r.hostId).slice(0, 20).map((a) => a.address),
      fingerprints: fps.slice(0, 20).map((f) => ({ kind: f.kind, algorithm: f.algorithm, value: f.value })),
      authorities: authorities.filter((a) => a.hostId === r.hostId).slice(0, 20).map((a) => a.authority),
      production: { record, confirmed: isProduction(record, undefined) },
      placements: mine.filter((p) => mayRead.has(p.systemId)).map((p) => ({
        system_id: p.systemId, name: named.get(p.systemId)?.name ?? null, ...namesakes(p.systemId), prefix: named.get(p.systemId)?.prefix ?? null, scope: p.scope, mark: p.mark,
        production: isProduction(record, p.mark),
      })),
      hidden_placements: mine.filter((p) => !mayRead.has(p.systemId)).length,
      first_seen_at: iso(r.firstSeenAt),
      last_seen_at: iso(r.lastSeenAt),
      last_seen_by: { user: who.user(r.lastSeenUserId), device: who.device(r.lastSeenDeviceId) },
    }
  })
}

/**
 * GET /api/manager/knowledge/records: the clusters and cloud accounts the caller may read (the same rule as for host records:
 * a manager all; an operator those they uploaded facts about or last saw, and those placed in a system they may read). Filters: kind
 * (`cluster` or `cloud_account`; both by default), provider, q (part of the label, an address or the id), system (a system's id: its records).
 */
export async function listRecords(scope: Scope, query: Query) {
  known(query, ['kind', 'provider', 'q', 'system'])
  const p = listParams(query, RECORD_SORTS, 'last_seen_at')
  const kind = oneOf(query, 'kind', NON_HOST)
  const provider = oneOf(query, 'provider', ['aws', 'azure', 'gcp'] as const)
  const q = text(query, 'q')
  const system = text(query, 'system')
  const h = registryHost
  const where = and(
    kind ? eq(h.kind, kind) : inArray(h.kind, NON_HOST),
    provider ? eq(h.provider, provider) : undefined,
    hostRecordsVisible(scope),
    q
      ? or(
        sql`${h.machineName} ilike ${contains(q)}`, sql`${h.givenName} ilike ${contains(q)}`, sql`${h.hostId} ilike ${contains(q)}`,
        inArray(h.hostId, scope.db.select({ id: registryAddress.hostId }).from(registryAddress).where(sql`${registryAddress.address} ilike ${contains(q)}`)),
      )
      : undefined,
    system ? inArray(h.hostId, scope.db.select({ id: registryPlacement.hostId }).from(registryPlacement).where(and(eq(registryPlacement.assigned, true), eq(registryPlacement.systemId, system)))) : undefined,
  )
  const column = { last_seen_at: h.lastSeenAt, first_seen_at: h.firstSeenAt, name: sql`coalesce(${h.givenName}, ${h.machineName})` }[p.sort]
  const direction = p.order === 'asc' ? asc : desc
  const [rows, [total]] = await Promise.all([
    scope.db.select().from(h).where(where).orderBy(direction(column), asc(h.hostId)).limit(p.limit).offset(p.offset),
    scope.db.select({ n: count() }).from(h).where(where),
  ])
  return pageOf(await present(scope, rows), total?.n ?? 0, p)
}

/** GET /api/manager/knowledge/records/<id>: one cluster or cloud account with the records related to it (see the top of the file). */
export async function recordDetail(scope: Scope, hostId: string, query: Query) {
  known(query, [])
  const [row] = await scope.db.select().from(registryHost).where(and(eq(registryHost.hostId, hostId), inArray(registryHost.kind, NON_HOST), hostRecordsVisible(scope)))
  if (!row) throw new NotFound('record not found')
  const [[record], related] = await Promise.all([present(scope, [row]), relatedOf(scope, hostId)])
  const { ways, panels } = await accessOf(scope, hostId, record!.placements.map((p) => p.scope), record!.hidden_placements)
  return { v: 1, ...record!, ways: ways.items, hidden_ways: ways.hidden, panels: panels.items, hidden_panels: panels.hidden, related: related.items, hidden_related: related.hidden }
}
