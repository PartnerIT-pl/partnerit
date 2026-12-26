// The facts of a Kubernetes cluster or a cloud account, read by their keys (the collectors in partnerit-app/crates/kb/src/collect/
// kubernetes.rs and aws.rs write them; tests/target-facts-unit.ts checks the shapes). A key such as
// `ns[shop].workload[deploy/web].owner` names a thing (the workload `deploy/web` of the namespace `shop`) and one property of it
// (`owner`); `contentsOf` puts the facts of one thing in one row, so that a person reads tables and not keys. A key of no known
// shape, which an agent may have written, stays a key with its value.
import type { Fact } from './api-types'

export const FAMILIES = ['ns', 'workload', 'gitops', 'host', 'storageclass', 'ingressclass', 'api', 'eks', 'resource'] as const
export type Family = (typeof FAMILIES)[number]

export interface FactPlace {
  family: Family | 'about'
  /** The namespace or the region the thing is in; null for a thing of the whole record. */
  part: string | null
  /** The thing: `deploy/web`, `argocd:shop`, `shop.example.test`, `eks:cluster/prod-eu` (an AKS cluster is `aks:cluster/…` and a GKE cluster `gke:cluster/…`; both share the family `eks`). For `about` the key. */
  name: string
  /** The property of the thing; an empty string for its own value. */
  field: string
}

/** The properties the pages have a name for. */
const FIELDS: Record<Family, readonly string[]> = {
  ns: ['exists', 'purpose', 'workload_count', 'host_count'],
  workload: ['', 'containers', 'owner'],
  gitops: ['', 'path', 'automated', 'self_heal', 'suspended'],
  host: ['', 'via', 'class'],
  storageclass: [''],
  ingressclass: ['controller', 'default'],
  api: ['kinds'],
  eks: ['', 'arn', 'version', 'endpoint', 'created', 'tags'],
  resource: ['', 'tags'],
}
export const ABOUT_KEYS = [
  'k8s.version', 'k8s.distribution', 'k8s.uid', 'k8s.ns.count', 'k8s.cloud.account', 'k8s.cloud.cluster', 'k8s.cloud.region', 'k8s.cloud.record', 'k8s.cloud.service', 'cloud.account', 'cloud.alias', 'cloud.partition', 'cloud.tenant',
] as const

/** Where the fact of a cluster or an account belongs, or null for a key of no known shape. */
export function placeOf(key: string): FactPlace | null {
  if ((ABOUT_KEYS as readonly string[]).includes(key)) return { family: 'about', part: null, name: key, field: '' }
  const place = ((): FactPlace | null => {
    const inside = /^(ns|region)\[([^\]]+)\]\.(workload|gitops|host|resource)\[([^\]]+)\](?:\.(.+))?$/.exec(key)
    if (inside) {
      const [, base, part, family, name, field = ''] = inside as unknown as [string, string, string, Family, string, string?]
      if ((base === 'region') !== (family === 'resource')) return null
      return { family: family === 'resource' && (name.startsWith('eks:cluster/') || name.startsWith('aks:cluster/') || name.startsWith('gke:cluster/')) ? 'eks' : family, part, name, field }
    }
    const namespace = /^ns\[([^\]]+)\]\.([a-z_]+)$/.exec(key)
    if (namespace) return { family: 'ns', part: null, name: namespace[1]!, field: namespace[2]! }
    const cluster = /^k8s\.(storageclass|ingressclass|api)\[([^\]]+)\](?:\.(.+))?$/.exec(key)
    return cluster ? { family: cluster[1] as Family, part: null, name: cluster[2]!, field: cluster[3] ?? '' } : null
  })()
  return place && FIELDS[place.family as Family].includes(place.field) ? place : null
}

/** The catalogue key of what a fact says (`knowledge.factName.workload_owner`), or null when the key itself has to do. */
export function factName(key: string): string | null {
  const place = placeOf(key)
  if (!place) return null
  return place.family === 'about' ? key.replace(/\./g, '_') : place.field ? `${place.family}_${place.field}` : place.family
}

export interface ContentRow {
  id: string
  part: string | null
  name: string
  facts: Record<string, Fact>
}

export interface Contents {
  about: Fact[]
  groups: Array<{ family: Family; rows: ContentRow[] }>
  /** Facts of a key of no known shape, by key. The access entries are left out: they have a table of their own. */
  other: Fact[]
}

const natural = new Intl.Collator('en', { numeric: true })

export function contentsOf(facts: readonly Fact[]): Contents {
  const rows = new Map<Family, Map<string, ContentRow>>()
  const about: Fact[] = []
  const other: Fact[] = []
  for (const fact of facts) {
    if (fact.key.startsWith('access.')) continue
    const place = placeOf(fact.key)
    if (!place) other.push(fact)
    else if (place.family === 'about') about.push(fact)
    else {
      const family = rows.get(place.family) ?? rows.set(place.family, new Map()).get(place.family)!
      const id = `${place.part ?? ''}\u0000${place.name}`
      const row = family.get(id) ?? family.set(id, { id, part: place.part, name: place.name, facts: {} }).get(id)!
      row.facts[place.field] = fact
    }
  }
  const order = (a: string | null, b: string | null) => natural.compare(a ?? '', b ?? '')
  about.sort((a, b) => ABOUT_KEYS.indexOf(a.key as never) - ABOUT_KEYS.indexOf(b.key as never))
  other.sort((a, b) => natural.compare(a.key, b.key))
  return {
    about,
    groups: FAMILIES.flatMap((family) => {
      const list = [...(rows.get(family)?.values() ?? [])]
      return list.length ? [{ family, rows: list.sort((a, b) => order(a.part, b.part) || order(a.name, b.name)) }] : []
    }),
    other,
  }
}

const WORKLOAD_KINDS: Record<string, string> = { deploy: 'Deployment', sts: 'StatefulSet', ds: 'DaemonSet', cronjob: 'CronJob' }
/** `deploy/web` as Kubernetes names it: the kind `Deployment` and the name `web`. */
export function workloadOf(name: string): { kind: string | null; name: string } {
  const at = name.indexOf('/')
  const kind = WORKLOAD_KINDS[name.slice(0, Math.max(at, 0))]
  return kind ? { kind, name: name.slice(at + 1) } : { kind: null, name }
}

const TOOLS: Record<string, string> = { argocd: 'Argo CD', flux: 'Flux', 'flux-helm': 'Flux (Helm)', helm: 'Helm' }
/** `argocd:shop` as a person says it: the tool `Argo CD` and its object `shop`. */
export function managerOf(value: string): { tool: string | null; name: string } {
  const at = value.indexOf(':')
  const tool = TOOLS[value.slice(0, Math.max(at, 0))]
  return tool ? { tool, name: value.slice(at + 1) } : { tool: null, name: value }
}

/** `rds:db/shop-main`: the service `rds` and the resource `db/shop-main`. */
export function resourceOf(name: string): { service: string; name: string } {
  const at = name.indexOf(':')
  return at < 0 ? { service: '', name } : { service: name.slice(0, at), name: name.slice(at + 1) }
}

/** `ebs.csi.aws.com, default, expandable`: the driver and the two properties a storage class may have. */
export function storageClassOf(value: string): { driver: string; isDefault: boolean; expandable: boolean } {
  const [driver = '', ...rest] = value.split(', ')
  return { driver, isDefault: rest.includes('default'), expandable: rest.includes('expandable') }
}

/** The facts of one thing as an agent recorded them: its value where it differs from the collector's. */
export const agentsView = (facts: Record<string, Fact>): Record<string, Fact> =>
  Object.fromEntries(Object.entries(facts).map(([field, fact]) => [field, fact.conflict && fact.agent ? { ...fact, value: fact.agent.value } : fact]))

/** What happens to a change, from the properties of a GitOps application: the catalogue key under `knowledge.sync`. */
export function syncOf(facts: Record<string, Fact>): 'suspended' | 'healing' | 'automated' | 'manual' | 'running' | null {
  const said = (field: string) => facts[field]?.value
  if (said('suspended') === true) return 'suspended'
  if (said('suspended') === false) return 'running'
  if (said('automated') === false) return 'manual'
  if (said('automated') === true) return said('self_heal') === true ? 'healing' : 'automated'
  return null
}
