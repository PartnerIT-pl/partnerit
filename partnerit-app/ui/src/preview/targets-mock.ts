// PREVIEW-ONLY: the commands for Kubernetes clusters and cloud accounts (registry_targets_list, registry_context_link, ...),
// answered with fake data and the rules of the core (targets-api.ts and crates/services/src/registry_targets.rs are the
// contract). Names, addresses and ids are visibly fake.
//
// Fixtures: two clusters and one account across three systems (Shop, Billing, Platform).
//   prod-eu     reached by the context prod-eu (usable); its name suggests production (a suggestion, no effect) and
//               its placement in Shop is confirmed production; placed in Shop (namespaces) and Billing; the account
//               shop-aws is the account of this EKS cluster; another core also reaches it
//   staging-eu  reached by the context staging, which MOVED (do not use); its identity is not confirmed; in Platform
//   shop-aws    an AWS account; its profile shop-sso has an EXPIRED login (login command shown); confirmed production;
//               in Shop (one region) and Platform (the whole account)
//   free        the contexts dev-kind and old-lab and the profile sandbox are not linked; one kubeconfig is unreadable
//
// Query parameters (with the others of preview/main.ts):
//   targets=empty|fail          nothing is linked and nothing found; the list cannot be read (registry_unavailable)
//   targetq=rebuilt|restored|several   linking the context dev-kind asks the question of a rebuilt cluster (record
//                               staging-eu), of a restored copy, or of several records (cluster_ambiguous); the same
//                               call with a decision goes on
//   targeterr=login|unreachable|tool    a contact (link, check, collect) is refused: login expired, no answer, no kubectl
//   targetoff=1                 the collection is switched off for every record (check says collection_disabled)
import { emit } from './emit'
import type { CollectionReport, FreeContext, FreeProfile, LinkAnswer, PlacementView, Scope, SystemRef, TargetRow, TargetsView, Way, WayMeaning, WayState } from '../targets-api'

/** The core's `meaning` of a state (crates/kb-tools/src/person.rs `meaning`). */
const MEANING: Record<WayState, WayMeaning> = {
  ok: 'usable', login_expired: 'needs_login', needs_person: 'needs_person', unreachable: 'not_reached',
  tool_missing: 'tool_missing', moved: 'do_not_use', ambiguous: 'do_not_use', failed: 'failed',
}
const meaningOf = (state: WayState | null): WayMeaning => (state ? MEANING[state] : 'not_checked')

const SHOP: SystemRef = { id: '5f1c2a9e-0000-4000-8000-00000000a001', name: 'Shop', prefix: 'shop' }
const BILLING: SystemRef = { id: '5f1c2a9e-0000-4000-8000-00000000a002', name: 'Billing', prefix: 'bill' }
const PLATFORM: SystemRef = { id: '5f1c2a9e-0000-4000-8000-00000000a003', name: 'Platform', prefix: 'plat' }
const SYSTEMS = [SHOP, BILLING, PLATFORM]
const CORE = 'demo@ws.example.test (core-00000000000000000000000000000007)'

const PROD_EU = 'c1000000-0000-4000-8000-000000000001'
const STAGING_EU = 'c1000000-0000-4000-8000-000000000002'
const SHOP_AWS = 'a1000000-0000-4000-8000-000000000001'

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString()

const way = (p: Partial<Way> & Pick<Way, 'binding' | 'config'>): Way => ({
  context: null, server: null, profile: null, region: null, login: null, login_command: null, command: '', state: null,
  meaning: 'not_checked', verified_at: null, identity: null, rights: null, client_version: null, ...p,
})
const withState = (w: Way, state: WayState | null): Way => ({ ...w, state, meaning: meaningOf(state) })
const placement = (system: SystemRef, scope: Partial<Scope> = {}, production: PlacementView['production'] = null): PlacementView => ({
  system, namespaces: scope.namespaces ?? [], regions: scope.regions ?? [], tags: scope.tags ?? {},
  whole: !scope.namespaces?.length && !scope.regions?.length && !Object.keys(scope.tags ?? {}).length,
  production, counts_as_production: production === 'confirmed',
})

function fixtures(): TargetRow[] {
  const none = { runs: [], at: null, report: null, reported_at: null, reported_by: null }
  return [
    {
      record_id: PROD_EU, short_id: 'c1000000', kind: 'cluster', provider: null, label: 'prod-eu', identity_confirmed: true,
      addresses: ['api.prod-eu.example.test:6443'], account: { record: SHOP_AWS, account: '123456789012', cluster: 'prod-eu', region: 'eu-west-1' },
      production: 'suggested', counts_as_production: false,
      systems: [placement(SHOP, { namespaces: ['shop', 'checkout'] }, 'confirmed'), placement(BILLING, { namespaces: ['billing'] })],
      ways: [
        withState(way({
          binding: 'k8s-prod-eu', config: '~/.kube/config', context: 'prod-eu', server: 'https://api.prod-eu.example.test:6443',
          command: 'kubectl --context prod-eu version', verified_at: ago(12), identity: 'demo-admin', rights: 'read-only', client_version: 'v1.31.0',
        }), 'ok'),
      ],
      gone_ways: [],
      other_cores: [{ core: 'demo@jump.example.test (core-00000000000000000000000000000009)', config: '~/.kube/config', context: 'eu-prod', profile: null, region: null, state: 'ok', meaning: 'usable', verified_at: ago(300) }],
      reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(12), this_core: true }],
      collection_disabled: false,
      last_collection: { runs: [{ collector: 'k8s.identity', collected_at: ago(12), complete: true, reported: 3 }, { collector: 'k8s.workloads', collected_at: ago(12), complete: true, reported: 41 }], at: ago(12), report: null, reported_at: null, reported_by: null },
    },
    {
      record_id: STAGING_EU, short_id: 'c1000000', kind: 'cluster', provider: null, label: 'staging-eu', identity_confirmed: false,
      addresses: ['api.staging-eu.example.test:6443'], account: null, production: null, counts_as_production: false,
      systems: [placement(PLATFORM)],
      ways: [withState(way({ binding: 'k8s-staging', config: '~/.kube/config', context: 'staging', server: 'https://api.staging-new.example.test:6443', command: 'kubectl --context staging version', verified_at: ago(60) }), 'moved')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(60), this_core: true }],
      collection_disabled: false, last_collection: none,
    },
    {
      record_id: SHOP_AWS, short_id: 'a1000000', kind: 'cloud_account', provider: 'aws', label: 'shop-aws', identity_confirmed: true,
      addresses: ['123456789012'], account: null, production: 'confirmed', counts_as_production: true,
      systems: [placement(SHOP, { regions: ['eu-west-1'] }), placement(PLATFORM)],
      ways: [withState(way({
        binding: 'cloud-shop-sso', config: '~/.aws/config', profile: 'shop-sso', region: 'eu-west-1', login: 'sso', login_command: 'aws sso login --profile shop-sso',
        command: 'aws --profile shop-sso sts get-caller-identity', verified_at: ago(45),
      }), 'login_expired')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(45), this_core: true }],
      collection_disabled: false,
      last_collection: { runs: [{ collector: 'aws.identity', collected_at: ago(1500), complete: true, reported: 2 }], at: ago(1500), report: null, reported_at: null, reported_by: null },
    },
  ]
}

const FREE_CONTEXTS: FreeContext[] = [
  { config: '~/.kube/config', context: 'dev-kind', namespace: 'default', server: 'https://127.0.0.1:6443', current: false },
  { config: '~/.kube/config', context: 'old-lab', namespace: null, server: 'https://lab.example.test:6443', current: false },
]
const FREE_PROFILES: FreeProfile[] = [{ config: '~/.aws/config', profile: 'sandbox', region: 'eu-central-1', login: 'sso', account: '210987654321', role: 'ReadOnly' }]

export function targetsPreview(q: URLSearchParams) {
  const mode = q.get('targets')
  const question = q.get('targetq')
  const refusal = q.get('targeterr')
  let rows: TargetRow[] = mode === 'empty' ? [] : fixtures()
  let freeContexts = mode === 'empty' ? [] : structuredClone(FREE_CONTEXTS)
  let freeProfiles = mode === 'empty' ? [] : structuredClone(FREE_PROFILES)
  let created = 0
  const off = q.get('targetoff') === '1'
  if (off) rows = rows.map((r) => ({ ...r, collection_disabled: true }))

  const fail = (code: string, data?: Record<string, unknown>): never => {
    throw { code, data }
  }
  const find = (id: unknown) => rows.find((r) => r.record_id === id) ?? fail('registry_unknown_host')
  const system = (id: unknown) => SYSTEMS.find((s) => s.id === id) ?? fail('registry_unknown_system')
  const changed = () => void emit('kb_changed', { revision: Date.now(), kb_seq: 1, documents: [], notes: [], facts: true, settings: true })
  const put = (row: TargetRow) => {
    rows = rows.map((r) => (r.record_id === row.record_id ? row : r))
    changed()
    return structuredClone(row)
  }
  const contact = () => {
    if (refusal === 'login') fail('target_login_expired', { message: 'the login has expired' })
    if (refusal === 'unreachable') fail('target_unreachable', { message: 'no answer' })
    if (refusal === 'tool') fail('target_tool_missing', { message: 'kubectl is not installed' })
  }

  /** The scope rules of the core: the whole record is said, never implied. */
  function scopeOf(row: TargetRow, raw: unknown): Scope {
    const s = (raw ?? {}) as Scope
    const parts = (s.namespaces?.length ?? 0) + (s.regions?.length ?? 0) + Object.keys(s.tags ?? {}).length
    if (!parts && !s.whole) fail('target_scope_required')
    if (parts && s.whole) fail('target_scope_invalid', { detail: 'a scope and the whole record together' })
    if (row.kind === 'cluster' && (s.regions?.length || Object.keys(s.tags ?? {}).length)) fail('target_scope_invalid', { detail: 'a cluster is divided by namespaces' })
    if (row.kind === 'cloud_account' && s.namespaces?.length) fail('target_scope_invalid', { detail: 'an account is divided by regions and tags' })
    return s
  }

  function newRow(label: string, kind: TargetRow['kind'], context: string, server: string | null): TargetRow {
    created += 1
    const id = `c2000000-0000-4000-8000-${String(created).padStart(12, '0')}`
    return {
      record_id: id, short_id: id.slice(0, 8), kind, provider: kind === 'cloud_account' ? 'aws' : null, label, identity_confirmed: true,
      addresses: server ? [server.replace(/^https:\/\//, '')] : [], account: null,
      production: /prod/i.test(label) ? 'suggested' : null, counts_as_production: false, systems: [],
      ways: [withState(way({ binding: `k8s-${context}`, config: '~/.kube/config', context, server, command: `kubectl --context ${context} version`, verified_at: new Date().toISOString() }), 'ok')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: new Date().toISOString(), this_core: true }],
      collection_disabled: off, last_collection: { runs: [], at: null, report: null, reported_at: null, reported_by: null },
    }
  }

  function afterLink(row: TargetRow, a: Record<string, unknown>, identified: boolean, createdNew: boolean): LinkAnswer {
    let placed: 'placed' | 'already' | null = null
    if (a.systemId) {
      const sys = system(a.systemId)
      const scope = scopeOf(row, a.scope)
      if (row.systems.some((p) => p.system.id === sys.id)) placed = 'already'
      else {
        row = { ...row, systems: [...row.systems, placement(sys, scope)] }
        placed = 'placed'
      }
    } else if (a.scope) fail('target_scope_invalid', { detail: 'a scope needs a system' })
    rows = createdNew ? [...rows, row] : rows.map((r) => (r.record_id === row.record_id ? row : r))
    changed()
    return { state: 'linked', record: structuredClone(row), created: createdNew, identified, placement: placed }
  }

  function linkContext(a: Record<string, unknown>): LinkAnswer {
    const name = String(a.context)
    const free = freeContexts.find((c) => c.context === name) ?? fail('target_unknown_context', { message: 'unknown context' })
    contact()
    const decision = a.decision as { choice: string; recordId?: string } | undefined
    if (!decision && question && name === 'dev-kind') {
      const records = question === 'several' ? [PROD_EU, STAGING_EU] : [STAGING_EU]
      return {
        state: 'undecided', refusal: question === 'several' ? 'cluster_ambiguous' : 'cluster_rebuilt', context: name, config: free.config,
        details: {
          reason: question === 'several' ? 'several' : question === 'restored' ? 'restored_copy' : 'rebuilt', records, address: free.server?.replace(/^https:\/\//, '') ?? '',
          same: question === 'restored' ? ['address', 'authority'] : question === 'several' ? ['address'] : ['address'],
          differs: question === 'restored' ? ['uid'] : question === 'several' ? [] : ['uid', 'authority'],
          not_read: question === 'several' ? ['uid', 'authority'] : [],
        },
        records: structuredClone(rows.filter((r) => records.includes(r.record_id))),
      }
    }
    freeContexts = freeContexts.filter((c) => c !== free)
    if (decision?.choice === 'same') {
      const target = find(decision.recordId)
      const added = withState(way({ binding: `k8s-${name}`, config: free.config, context: name, server: free.server, command: `kubectl --context ${name} version`, verified_at: new Date().toISOString() }), 'ok')
      return afterLink({ ...target, identity_confirmed: true, ways: [...target.ways, added] }, a, true, false)
    }
    return afterLink(newRow(String(a.name ?? name), 'cluster', name, free.server), a, true, true)
  }

  function linkProfile(a: Record<string, unknown>): LinkAnswer {
    const name = String(a.profile)
    const free = freeProfiles.find((p) => p.profile === name) ?? fail('target_unknown_profile', { message: 'unknown profile' })
    if (!free.region && !a.region) fail('target_region_needed', { message: 'give a region' })
    contact()
    freeProfiles = freeProfiles.filter((p) => p !== free)
    created += 1
    const id = `a2000000-0000-4000-8000-${String(created).padStart(12, '0')}`
    const row: TargetRow = {
      record_id: id, short_id: id.slice(0, 8), kind: 'cloud_account', provider: 'aws', label: String(a.name ?? name), identity_confirmed: true,
      addresses: [free.account ?? ''], account: null, production: null, counts_as_production: false, systems: [],
      ways: [withState(way({ binding: `cloud-${name}`, config: free.config, profile: name, region: String(a.region ?? free.region), login: free.login, command: `aws --profile ${name} sts get-caller-identity`, verified_at: new Date().toISOString() }), 'ok')],
      gone_ways: [], other_cores: [], reachable_from: [], collection_disabled: off, last_collection: { runs: [], at: null, report: null, reported_at: null, reported_by: null },
    }
    return afterLink(row, a, true, true)
  }

  function report(row: TargetRow): CollectionReport {
    const sec = (n: number) => Math.round(n * 100) / 100
    return {
      record: row.record_id, label: row.label, outcome: 'collected', message: 'collected', seconds: sec(1.4),
      collectors: [{ collector: row.kind === 'cluster' ? 'k8s.workloads' : 'aws.identity', status: 'run', complete: true, added: 3, superseded: 1, unchanged: 12, gone: 0, to_confirm: 0, secrets: 0, seconds: 0.6 }],
      commands: row.ways.slice(0, 1).flatMap((w) => [{ command: w.command, outcome: 'ok', seconds: 0.4 }, { command: w.context ? `kubectl --context ${w.context} get namespaces -o name` : `aws --profile ${w.profile} sts get-caller-identity`, outcome: 'ok', seconds: 0.5 }]),
    }
  }

  function handle(cmd: string, a: Record<string, unknown>): { value: unknown } | undefined {
    switch (cmd) {
      case 'registry_targets_list': {
        if (mode === 'fail') fail('registry_unavailable')
        const view: TargetsView = {
          core: CORE, kube: true, aws: true, records: structuredClone(rows), records_total: rows.length,
          contexts_free: structuredClone(freeContexts), profiles_free: structuredClone(freeProfiles),
          problems: mode === 'empty' ? [] : [{ tool: 'kubeconfig', config: '~/.kube/broken.yaml', state: 'unreadable' }], left_out: 0,
        }
        return { value: view }
      }
      case 'registry_context_link':
        return { value: linkContext(a) }
      case 'registry_profile_link':
        return { value: linkProfile(a) }
      case 'registry_target_place': {
        const row = find(a.recordId)
        const sys = system(a.systemId)
        const scope = scopeOf(row, a.scope)
        if (row.systems.some((p) => p.system.id === sys.id)) fail('target_already_placed')
        return { value: put({ ...row, systems: [...row.systems, placement(sys, scope)] }) }
      }
      case 'registry_target_scope_set': {
        const row = find(a.recordId)
        const sys = system(a.systemId)
        const scope = scopeOf(row, a.scope)
        const old = row.systems.find((p) => p.system.id === sys.id) ?? fail('target_not_placed')
        return { value: put({ ...row, systems: row.systems.map((p) => (p === old ? { ...placement(sys, scope, old.production) } : p)) }) }
      }
      case 'registry_target_unplace': {
        const row = find(a.recordId)
        system(a.systemId)
        if (!row.systems.some((p) => p.system.id === a.systemId)) fail('target_not_placed')
        return { value: put({ ...row, systems: row.systems.filter((p) => p.system.id !== a.systemId) }) }
      }
      case 'registry_target_production_set': {
        const row = find(a.recordId)
        const on = a.production === true
        if (!a.systemId) {
          const mark = on ? 'confirmed' : null
          return { value: put({ ...row, production: mark, counts_as_production: on }) }
        }
        if (!row.systems.some((p) => p.system.id === a.systemId)) fail('target_not_placed')
        return { value: put({ ...row, systems: row.systems.map((p) => (p.system.id === a.systemId ? { ...p, production: on ? 'confirmed' : null, counts_as_production: on } : p)) }) }
      }
      case 'registry_target_check': {
        const row = find(a.recordId)
        if (off) return { value: { outcome: 'collection_disabled', contexts: [], profiles: [], record: structuredClone(row) } }
        if (!row.ways.length) return { value: { outcome: 'no_way_in', contexts: [], profiles: [], record: structuredClone(row) } }
        if (a.binding && !row.ways.some((w) => w.binding === a.binding)) fail('target_no_such_way')
        contact()
        return {
          value: {
            outcome: 'checked', record: structuredClone(row),
            contexts: row.ways.filter((w) => w.context).map((w) => ({ config: w.config, context: w.context, record: row.record_id, state: w.state ?? 'ok', message: '' })),
            profiles: row.ways.filter((w) => w.profile).map((w) => ({ config: w.config, profile: w.profile, record: row.record_id, state: w.state ?? 'ok', message: '' })),
          },
        }
      }
      case 'registry_target_collect': {
        const row = find(a.recordId)
        if (a.systemId) system(a.systemId)
        if (!row.ways.length) fail('target_no_way_in', { message: 'no context or profile of this core reaches the record' })
        contact()
        const rep: CollectionReport = off ? { ...report(row), outcome: 'disabled', message: 'collection is switched off', collectors: [], commands: [] } : report(row)
        const at = new Date().toISOString()
        const next = { ...row, last_collection: { ...row.last_collection, at, report: rep, reported_at: at, reported_by: 'person' as const } }
        return { value: { report: rep, record: put(next) } }
      }
      case 'registry_target_delete_info': {
        const row = find(a.recordId)
        return { value: { record: structuredClone(row), confirm_name: row.label, systems: row.systems.map((p) => p.system), notes: 2, facts: 40, ways: row.ways.length, issues: null } }
      }
      case 'registry_target_delete': {
        const row = find(a.recordId)
        if (a.confirmName !== row.label) fail('target_name_mismatch')
        rows = rows.filter((r) => r !== row)
        changed()
        return { value: { record: row.record_id, short_id: row.short_id, kind: row.kind, systems: row.systems.map((p) => p.system.id), removed: { facts: 40, notes: 2 }, issues_untied: 0, issues_failed: 0, problems: [] } }
      }
      default:
        return undefined
    }
  }

  return { handle }
}
