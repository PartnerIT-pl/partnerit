// The facts of a system or a host (kb_facts) in the groups the Systems view shows them in: by what an administrator looks
// for, not by who recorded them. Pure functions over the data, without Vue and without texts: what a group, a table or a
// field is called is in the catalogues (`kb.fact`), and kb-fact-text.ts puts the words to the keys. The page's checks run
// this file under Node (scripts/check-kb-facts.mjs), so its imports are types only.
//
// The generated ARCHITECTURE.md (crates/kb/src/render.rs), which agents read in English, sorts the same facts into sections
// and tables. The keys, the families and the way a key is taken apart are the same here, and the check compares both files,
// so a key that one of them learns is not forgotten in the other. Two differences are meant: the page has fewer groups,
// because each is a line on the screen, and an agent's fact stands in the group of its subject, beside what the collectors
// read about it, not in a table of its own.
import type { AgentFact, CollectedFact, FactValue, HostFacts } from './kb-api'

// ---- the groups

export type GroupId = 'system' | 'network' | 'storage' | 'services' | 'containers' | 'accounts' | 'updates' | 'role' | 'cluster' | 'cloud' | 'config' | 'other' | 'ways'

/** The order on the page. The ways into the host come last: the page shows them above, with their buttons (AccessList.vue,
 *  TargetWays.vue), and here they are only the facts behind them. */
export const GROUPS: readonly GroupId[] = ['cluster', 'cloud', 'system', 'network', 'storage', 'services', 'containers', 'accounts', 'updates', 'role', 'config', 'other', 'ways']

/** Which group a known key belongs to, by its beginning. */
export const PREFIXES: readonly (readonly [prefix: string, group: GroupId])[] = [
  ['host.', 'system'],
  ['os.', 'system'],
  ['virt.', 'system'],
  ['time.', 'system'],
  ['hw.', 'system'],
  ['cpu.', 'system'],
  ['mem.', 'system'],
  ['fs[', 'storage'],
  ['disk[', 'storage'],
  ['pool[', 'storage'],
  ['lvm.', 'storage'],
  ['net.', 'network'],
  ['pkg.', 'services'],
  ['windows.features', 'services'],
  ['svc[', 'services'],
  ['container', 'containers'],
  ['accounts.', 'accounts'],
  ['ssh.host_keys', 'accounts'],
  ['updates.', 'updates'],
  ['firewall.', 'updates'],
  ['k8s.', 'cluster'],
  ['ns[', 'cluster'],
  ['cloud.', 'cloud'],
  ['region[', 'cloud'],
  ['access.', 'ways'],
]

/** The group of a subject an agent names (`Subject` in crates/kb/src/model.rs), for a key the page does not know. */
export const SUBJECT_GROUPS: Readonly<Record<string, GroupId>> = {
  os: 'system',
  hardware: 'system',
  network: 'network',
  port: 'network',
  storage: 'storage',
  service: 'services',
  software: 'services',
  version: 'services',
  role: 'role',
  dependency: 'role',
  config: 'config',
  other: 'other',
}

export function groupOf(key: string, subject?: string | null): GroupId {
  const known = PREFIXES.find(([p]) => key.startsWith(p))
  if (known) return known[1]
  return subject && Object.hasOwn(SUBJECT_GROUPS, subject) ? SUBJECT_GROUPS[subject]! : 'other'
}

// ---- the keys

/** The keys with a name of their own (`kb.fact.label`), in the order they are read in. */
export const SCALARS: readonly string[] = [
  'host.name',
  'host.fqdn',
  'host.domain',
  'os.release.pretty_name',
  'os.release.name',
  'os.release.version_id',
  'os.release.version',
  'os.release.version_codename',
  'os.release.id',
  'os.release.id_like',
  'os.release.platform_id',
  'os.build',
  'os.kernel.name',
  'os.kernel.release',
  'os.arch',
  'virt.type',
  'hw.vendor',
  'hw.product',
  'cpu.count',
  'cpu.model',
  'mem.total_bytes',
  'mem.swap_bytes',
  'host.boot_time',
  'time.zone',
  'net.interfaces',
  'net.ipv4_addresses',
  'net.route.default_ipv4',
  'net.dns.servers',
  'net.dns.search',
  'pkg.manager',
  'pkg.count',
  'windows.features',
  'container.tools',
  'container.docker.image_count',
  'container.podman.image_count',
  'accounts.login_shell_count',
  'accounts.enabled_local_count',
  'ssh.host_keys',
  'updates.pending_count',
  'updates.source',
  'updates.hotfix_count',
  'updates.newest_hotfix',
  'firewall.tools',
  'firewall.active_services',
  'firewall.loaded_modules',
  'firewall.nft_rule_count',
  'firewall.iptables_rule_count',
  'k8s.version',
  'k8s.distribution',
  'k8s.uid',
  'k8s.ns.count',
  'k8s.cloud.service',
  'k8s.cloud.account',
  'k8s.cloud.region',
  'k8s.cloud.cluster',
  'k8s.cloud.record',
  'cloud.account',
  'cloud.alias',
  'cloud.partition',
  'cloud.tenant',
]

/** The keys that come once per thing (a file system, a port, a service), each a table: its base and its columns in order.
 *  `''` is a value without a field. A field that is not listed gets a column behind the others. */
export const FAMILIES: Readonly<Record<string, readonly string[]>> = {
  fs: ['use_percent', 'size_bytes', 'type', 'device'],
  disk: ['size_bytes'],
  pool: ['use_percent', 'size_bytes', 'health'],
  'lvm.vg': ['size_bytes', 'free_bytes'],
  'lvm.lv': ['size_bytes'],
  'net.iface': ['ipv4', 'ipv6'],
  'net.listen': ['process', 'addresses'],
  'pkg.version': [''],
  svc: ['state', 'enabled'],
  container: ['state', 'image', 'tool'],
  'accounts.group': ['member_count'],
  'firewall.profile': ['enabled'],
  'k8s.api': ['kinds'],
  'k8s.storageclass': [''],
  'k8s.ingressclass': ['controller', 'default'],
  'cloud.eks': [''],
  ns: ['exists', 'workload_count', 'host_count', 'purpose'],
  'ns.workload': ['', 'containers', 'owner'],
  'ns.gitops': ['', 'path', 'automated', 'self_heal', 'suspended'],
  'ns.host': ['', 'via', 'class'],
  'region.resource': ['version', 'location', 'group', 'created', 'endpoint', 'tags', 'network_tags', 'arn', ''],
}

/** The fields of the tables that have a name of their own (`kb.fact.field`). */
export const FIELDS: readonly string[] = [...new Set(Object.values(FAMILIES).flat())].filter(Boolean)

export interface Place {
  /** The family (`fs`, `ns.workload`), or the whole key of a fact that stands alone. */
  base: string
  /** Which one of the family (`/var`, `shop / deploy/web`); null for a fact that stands alone. */
  index: string | null
  field: string
}

/** `base[index].field` in its parts; a key without brackets is its own base. */
export function splitKey(key: string): Place {
  const open = key.indexOf('[')
  const close = open < 0 ? -1 : key.indexOf(']', open)
  if (close < 0) return { base: key, index: null, field: '' }
  return { base: key.slice(0, open), index: key.slice(open + 1, close), field: key.slice(close + 1).replace(/^\./, '') }
}

/** Where a fact stands. A member inside a namespace or a region (`ns[shop].workload[deploy/web].owner`) is a row of its own
 *  (`ns.workload`, `shop / deploy/web`, `owner`). */
export function placeOf(key: string): Place {
  const outer = /^(ns|region)\[([^\]]*)\]\.?(.*)$/s.exec(key)
  if (outer) {
    const inner = splitKey(outer[3]!)
    if (inner.index !== null) return { base: `${outer[1]}.${inner.base}`, index: `${outer[2]} / ${inner.index}`, field: inner.field }
  }
  return splitKey(key)
}

/** Natural order: runs of digits compare as numbers (`tcp/22` before `tcp/443`). */
export function natural(a: string, b: string): number {
  const parts = (s: string) => s.match(/\d+|\D+/g) ?? []
  const [x, y] = [parts(a), parts(b)]
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] === y[i]) continue
    const [m, n] = [Number(x[i]), Number(y[i])]
    if (Number.isNaN(m) || Number.isNaN(n)) return x[i]! < y[i]! ? -1 : 1
    if (m !== n) return m - n
  }
  return x.length - y.length
}

const order = (key: string) => {
  const at = SCALARS.indexOf(key)
  return at < 0 ? SCALARS.length : at
}

// ---- who recorded a fact

/** A person's fact: its author starts with `user:` (`PERSON_AUTHOR_PREFIX` in crates/kb/src/model.rs). */
export const byPerson = (f: Pick<AgentFact, 'author'>) => f.author.startsWith('user:')

/** What one author recorded in one sitting: who, the channel, the session, the system and the day are said once over it. */
export interface Recording {
  id: string
  /** The first of them, for what they share. */
  first: AgentFact
  person: boolean
  facts: AgentFact[]
  /** How all of them were learned, when that is the same for every one of several. */
  basis: string | null
  conflicts: number
}

const SUBJECTS = Object.keys(SUBJECT_GROUPS)
const about = (f: AgentFact) => (SUBJECTS.includes(f.subject) ? SUBJECTS.indexOf(f.subject) : SUBJECTS.length)

/** The day of a time in this computer's zone, which is the one the page writes times in. */
const dayOf = (at: string) => {
  const d = new Date(at)
  return Number.isNaN(d.getTime()) ? at : `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`
}

/** The recordings of these facts: those with a conflict first, then the newest; inside one, conflicts first, then the keys in
 *  the order the collected ones have. */
export function recordings(facts: readonly AgentFact[]): Recording[] {
  const all = new Map<string, AgentFact[]>()
  for (const f of facts) {
    const key = JSON.stringify([f.author, f.protocol, f.session, f.system_id, f.origin, dayOf(f.recorded_at)])
    all.set(key, [...(all.get(key) ?? []), f])
  }
  return [...all.values()]
    .map((list) => {
      const sorted = [...list].sort((a, b) => Number(b.conflict) - Number(a.conflict) || order(a.key) - order(b.key) || about(a) - about(b) || natural(a.key, b.key))
      const first = sorted[0]!
      return {
        id: first.id,
        first,
        person: byPerson(first),
        facts: sorted,
        basis: sorted.length > 1 && first.basis && sorted.every((f) => f.basis === first.basis) ? first.basis : null,
        conflicts: sorted.filter((f) => f.conflict).length,
      }
    })
    .sort((a, b) => Number(b.conflicts > 0) - Number(a.conflicts > 0) || newest(b.facts).localeCompare(newest(a.facts)))
}
const newest = (facts: readonly AgentFact[]) => facts.reduce((n, f) => (f.recorded_at > n ? f.recorded_at : n), '')

// ---- what a group shows of one host

export interface FamilyRow {
  index: string
  /** By field; a field nobody read is missing. */
  cells: Record<string, CollectedFact>
}
export interface Family {
  base: string
  fields: string[]
  rows: FamilyRow[]
}
export interface GroupHost {
  host: HostFacts
  /** The facts that stand alone: a name and a value. */
  scalars: CollectedFact[]
  /** The tables. In the group of the ways in, each entry is a list of its fields instead of a row. */
  families: Family[]
  recorded: Recording[]
  /** Every collected fact of the group, for what is said of them together. */
  collected: CollectedFact[]
}
export interface Group {
  id: GroupId
  hosts: GroupHost[]
  /** How many things it holds: the facts that stand alone, the rows of the tables and what was recorded. */
  count: number
  conflicts: number
  byAgents: number
  byPeople: number
}

const isEntry = (base: string) => base.startsWith('access.')

function familiesOf(facts: readonly CollectedFact[]): { scalars: CollectedFact[]; families: Family[] } {
  const scalars: CollectedFact[] = []
  const families = new Map<string, Map<string, FamilyRow>>()
  for (const f of facts) {
    const at = placeOf(f.key)
    if (at.index === null || !(Object.hasOwn(FAMILIES, at.base) || isEntry(at.base))) {
      scalars.push(f)
      continue
    }
    const rows = families.get(at.base) ?? new Map<string, FamilyRow>()
    families.set(at.base, rows)
    const row = rows.get(at.index) ?? { index: at.index, cells: {} }
    rows.set(at.index, row)
    row.cells[at.field] = f
  }
  const rank = Object.keys(FAMILIES)
  return {
    scalars: scalars.sort((a, b) => order(a.key) - order(b.key) || natural(a.key, b.key)),
    families: [...families]
      .map(([base, rows]) => {
        const list = [...rows.values()].sort((a, b) => natural(a.index, b.index))
        const known = FAMILIES[base] ?? []
        const extra = [...new Set(list.flatMap((r) => Object.keys(r.cells)))].filter((f) => !known.includes(f)).sort()
        return { base, rows: list, fields: [...known, ...extra].filter((f) => list.some((r) => r.cells[f])) }
      })
      .sort((a, b) => rank.indexOf(a.base) - rank.indexOf(b.base) || natural(a.base, b.base)),
  }
}

/** The groups that hold anything, in the order of the page; in each, the hosts that have something in it, in the order they
 *  came in. `keep` leaves out the facts a filter does not want. */
export function groupsOf(hosts: readonly HostFacts[], keep: Keep = () => true): Group[] {
  const parts = hosts.map((host) => {
    const collected = new Map<GroupId, CollectedFact[]>()
    const recorded = new Map<GroupId, AgentFact[]>()
    for (const f of host.collected) if (keep(host, f)) collected.set(groupOf(f.key), [...(collected.get(groupOf(f.key)) ?? []), f])
    for (const f of host.agent) if (keep(host, f)) recorded.set(groupOf(f.key, f.subject), [...(recorded.get(groupOf(f.key, f.subject)) ?? []), f])
    return { host, collected, recorded }
  })
  return GROUPS.flatMap((id) => {
    const inGroup = parts.filter((p) => p.collected.has(id) || p.recorded.has(id))
    if (!inGroup.length) return []
    const list = inGroup.map((p): GroupHost => {
      const facts = p.collected.get(id) ?? []
      return { host: p.host, collected: facts, ...familiesOf(facts), recorded: recordings(p.recorded.get(id) ?? []) }
    })
    const agent = inGroup.flatMap((p) => p.recorded.get(id) ?? [])
    return [
      {
        id,
        hosts: list,
        count: agent.length + list.reduce((n, h) => n + h.scalars.length + h.families.reduce((m, f) => m + f.rows.length, 0), 0),
        conflicts: agent.filter((f) => f.conflict).length,
        byAgents: agent.filter((f) => !byPerson(f)).length,
        byPeople: agent.filter(byPerson).length,
      },
    ]
  })
}

/** Up to this many facts a description is read whole: every group is open, and there is nothing to sum up or to filter. */
export const FEW = 16
export const factCount = (hosts: readonly HostFacts[]) => hosts.reduce((n, h) => n + h.collected.length + h.agent.length, 0)

/** Whether every word occurs in the text. */
export const wordsOf = (typed: string) => typed.trim().toLowerCase().split(/\s+/).filter(Boolean)
export const matches = (words: readonly string[], text: string) => words.every((w) => text.toLowerCase().includes(w))

type Keep = (h: HostFacts, f: CollectedFact | AgentFact) => boolean

/** What a filter leaves, for the words that are typed: a fact that stands alone when its own text matches, a row of a table
 *  with all its cells when any of them does (the program of a port brings its addresses along). `textOf` is the fact in
 *  words, with its group and host; it is read once, not at every letter. */
export function filterOf(hosts: readonly HostFacts[], textOf: (h: HostFacts, f: CollectedFact | AgentFact) => string): (words: readonly string[]) => Keep {
  const rows = new Map<string, string[]>()
  const rowOf = (h: HostFacts, f: CollectedFact | AgentFact) => {
    const at = placeOf(f.key)
    return 'collector' in f ? `${h.host_id}|${at.base}|${at.index ?? ''}` : `${h.host_id}|${f.id}`
  }
  for (const h of hosts) {
    for (const f of [...h.collected, ...h.agent]) {
      const row = rowOf(h, f)
      const texts = rows.get(row)
      if (texts) texts.push(textOf(h, f))
      else rows.set(row, [textOf(h, f)])
    }
  }
  return (words) => {
    const kept = new Set([...rows].filter(([, texts]) => matches(words, texts.join(' '))).map(([row]) => row))
    return (h, f) => kept.has(rowOf(h, f))
  }
}

// ---- the short overview

const LOOPBACK = /^(127\.|::1$|\[::1\]$|localhost$|::ffff:127\.)/
/** A port that answers on this host alone; a port whose addresses nobody read is not called that. */
export const onlyLocal = (addresses: FactValue | undefined) => {
  const list = Array.isArray(addresses) ? addresses : typeof addresses === 'string' ? [addresses] : []
  return list.length > 0 && list.every((a) => LOOPBACK.test(a.replace(/%.*$/, '')))
}

export interface HostOverview {
  os: string | null
  kernel: string | null
  arch: string | null
  processors: number | null
  memory: number | null
  /** The fullest file system. */
  disk: { mount: string; percent: number } | null
  /** How many ports listen, and those that other hosts can reach, by number (`tcp/443`). */
  ports: { all: number; open: string[] } | null
  servicesRunning: number | null
  containers: { all: number; running: number } | null
  updates: { count: number; sure: boolean } | null
  cluster: { version: string | null; distribution: string | null; namespaces: number; workloads: number } | null
  cloud: { account: string | null; alias: string | null; regions: number; resources: number } | null
}

/** From this much on, a file system is called nearly full. */
export const NEARLY_FULL = 90

const RUNNING = /^(running|up|active)\b/i

/** What the collected facts say of a host in a few lines; what nobody read is null. */
export function overviewOf(h: HostFacts): HostOverview {
  const at = new Map(h.collected.map((f) => [f.key, f.value]))
  const text = (key: string) => (typeof at.get(key) === 'string' && at.get(key) !== '' ? String(at.get(key)) : null)
  const number = (key: string) => (typeof at.get(key) === 'number' ? (at.get(key) as number) : null)
  const { families } = familiesOf(h.collected)
  const rows = (base: string) => families.find((f) => f.base === base)?.rows ?? []
  let disk: HostOverview['disk'] = null
  for (const r of rows('fs')) {
    const percent = r.cells.use_percent?.value
    if (typeof percent === 'number' && percent > (disk?.percent ?? -1)) disk = { mount: r.index, percent }
  }
  const ports = rows('net.listen')
  const services = rows('svc').filter((r) => r.cells.state)
  const containers = rows('container')
  const [namespaces, workloads, resources] = [rows('ns'), rows('ns.workload'), rows('region.resource')]
  const pending = number('updates.pending_count')
  const cluster = at.has('k8s.version') || at.has('k8s.distribution') || namespaces.length
  const cloud = at.has('cloud.account') || resources.length
  return {
    os: text('os.release.pretty_name') ?? ([text('os.release.name'), text('os.release.version_id')].filter(Boolean).join(' ') || text('os.kernel.name')),
    kernel: text('os.kernel.release') ?? text('os.build'),
    arch: text('os.arch'),
    processors: number('cpu.count'),
    memory: number('mem.total_bytes'),
    disk,
    ports: ports.length ? { all: ports.length, open: ports.filter((r) => !onlyLocal(r.cells.addresses?.value)).map((r) => r.index) } : null,
    servicesRunning: services.length ? services.filter((r) => RUNNING.test(String(r.cells.state!.value))).length : null,
    containers: containers.length ? { all: containers.length, running: containers.filter((r) => RUNNING.test(String(r.cells.state?.value ?? ''))).length } : null,
    updates: pending === null ? null : { count: pending, sure: h.collected.find((f) => f.key === 'updates.pending_count')!.confidence !== 'to_confirm' },
    cluster: cluster ? { version: text('k8s.version'), distribution: text('k8s.distribution'), namespaces: number('k8s.ns.count') ?? namespaces.length, workloads: workloads.length } : null,
    cloud: cloud ? { account: text('cloud.account'), alias: text('cloud.alias'), regions: new Set(resources.map((r) => r.index.split(' / ')[0])).size, resources: resources.length } : null,
  }
}

// ---- the sources

export interface Source {
  collector: string
  command: string
  /** The last run; null when an older core does not say it. */
  at: string | null
  complete: boolean
  redacted: number
}

/** The collectors behind the facts of a host with their last run. A core of version 0.3.5 or older sends no runs: then the
 *  collectors and commands come from the facts, without a time of the run (their dates say when a value was first read). */
export function sourcesOf(h: HostFacts): Source[] {
  if (h.runs) return h.runs.map((r) => ({ collector: r.collector, command: r.command, at: r.collected_at, complete: r.complete, redacted: r.redacted }))
  const all = new Map<string, Source>()
  for (const f of h.collected) if (!all.has(f.collector)) all.set(f.collector, { collector: f.collector, command: f.command, at: null, complete: true, redacted: 0 })
  return [...all.values()].sort((a, b) => a.collector.localeCompare(b.collector))
}

/** The time of the newest run of these hosts; null when none is known. */
export const lastRun = (hosts: readonly HostFacts[]): string | null => hosts.flatMap((h) => h.runs ?? []).reduce<string | null>((n, r) => (!n || r.collected_at > n ? r.collected_at : n), null)
export const incompleteRuns = (hosts: readonly HostFacts[]) => hosts.reduce((n, h) => n + (h.runs ?? []).filter((r) => !r.complete).length, 0)

// ---- what changed

const slot = (h: HostFacts, f: CollectedFact | AgentFact) => ('collector' in f ? `${h.host_id}|${f.key}` : `${h.host_id}|${f.key}|${f.author}|${f.system_id ?? ''}`)
const same = (a: FactValue, b: FactValue) => JSON.stringify(a) === JSON.stringify(b)

/** The ids of the facts (`<host>-<fact>`) that are new or have another value than before, of hosts that were there before. */
export function changedFacts(before: readonly HostFacts[], after: readonly HostFacts[]): Set<string> {
  const old = new Map<string, FactValue>()
  const known = new Set(before.map((h) => h.host_id))
  for (const h of before) for (const f of [...h.collected, ...h.agent]) old.set(slot(h, f), f.value)
  const changed = new Set<string>()
  for (const h of after) {
    if (!known.has(h.host_id)) continue
    for (const f of [...h.collected, ...h.agent]) {
      const was = old.get(slot(h, f))
      if (was === undefined || !same(was, f.value)) changed.add(`${h.host_id}-${f.id}`)
    }
  }
  return changed
}
