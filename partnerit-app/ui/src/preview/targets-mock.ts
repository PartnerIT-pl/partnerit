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
//   shop-azure  an Azure subscription (job-n7uc); its login has EXPIRED (the core names `az login --tenant ...`); in Shop
//               (two resource groups and a tag, job-b3i6)
//   lab-gcp     a Google Cloud project (job-ip5j); its configuration works; in Platform
//   archive-eu  in no system; only another core reaches it, and the context this core had is gone from its file
//   free        the contexts dev-kind and old-lab, the AWS profile sandbox, the Azure subscription Sandbox and the Google
//               Cloud project demo-sandbox are not linked; one kubeconfig is unreadable, gcloud is missing for one file
//
// Query parameters (with the others of preview/main.ts):
//   targets=on|empty|none|fail  the fixtures; nothing is linked and nothing found; this core has no kubectl and no aws (as
//                               without the parameter); the list cannot be read (registry_unavailable)
//   targetsel=prod-eu|staging-eu|shop-aws|shop-azure|lab-gcp|archive-eu   the page of that record shown (with view=kb)
//   targetstate=<state>         the state of the first way of the record shown, else of prod-eu, at its last check
//                               (login_expired, needs_person, moved, ambiguous, ...)
//   targetways=elsewhere        the record shown is reached by another core only
//   targetdo=check|collect|commands|link|link-question|link-answered|link-add|link-errors|link-refused|link-again|place|scope|scope-account|
//            scope-bad (with targetsel=shop-azure: a resource group that breaks the rule typed, then Save)|
//            unplace|unlink|delete|delete-typed|production|toast   what is pressed then, see `scenario`
//   targetq=rebuilt|restored|tunnel|tunnel-known|unconfirmed|address|several   linking the context dev-kind asks the question of a rebuilt cluster (record
//                               staging-eu), of a restored copy, or of several records (cluster_ambiguous); tunnel,
//                               tunnel-known: a new address, or one the record has, and an authority the account may not
//                               read; unconfirmed: an authority that has none to be compared with; the same
//                               call with a decision goes on
//   targeterr=login|unreachable|tool    a contact (link, check, collect) is refused: login expired, no answer, no kubectl
//   targeterr=group             a scope with resource groups is refused by the core (target_scope_invalid, field resource_groups)
//   targetsmany=<n>             <n> more profiles that are not linked, most of them Azure subscriptions, some disabled
//   targetpick=<text>|targetsearch=<text>  with targetdo=link: typed in the search of the dialog, and its first match taken
//                               (targetpick) or the list left open (targetsearch; empty: the whole list)
//   targetoff=1                 the collection is switched off for every record (check says collection_disabled)
import { nextTick } from 'vue'
import { emit } from './emit'
import type { AccessEntry } from '../access'
import type { HostRow, SystemRow } from '../kb-api'
import { kb, selectTarget } from '../kb'
import { pressInRowMenu } from '../selftest-menu'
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
const SHOP_AZURE = 'a1000000-0000-4000-8000-000000000002'
const LAB_GCP = 'a1000000-0000-4000-8000-000000000003'
const FAKE_SUB = '00000000-0000-4000-8000-0000000000a1'

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString()

const way = (p: Partial<Way> & Pick<Way, 'binding' | 'config'>): Way => ({
  context: null, server: null, profile: null, region: null, login: null, login_command: null, command: '', state: null,
  meaning: 'not_checked', verified_at: null, identity: null, rights: null, client_version: null, ...p,
})
const withState = (w: Way, state: WayState | null): Way => ({ ...w, state, meaning: meaningOf(state) })
const placement = (system: SystemRef, scope: Partial<Scope> = {}, production: PlacementView['production'] = null): PlacementView => ({
  system, namespaces: scope.namespaces ?? [], regions: scope.regions ?? [], tags: scope.tags ?? {},
  ...(scope.resource_groups?.length ? { resource_groups: scope.resource_groups } : {}),
  whole: !scope.namespaces?.length && !scope.regions?.length && !scope.resource_groups?.length && !Object.keys(scope.tags ?? {}).length,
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
          command: 'kubectl --context prod-eu', verified_at: ago(12), identity: 'demo-admin', rights: 'read-only', client_version: 'v1.31.0',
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
      ways: [withState(way({ binding: 'k8s-staging', config: '~/.kube/config', context: 'staging', server: 'https://api.staging-new.example.test:6443', command: 'kubectl --context staging', verified_at: ago(60) }), 'moved')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(60), this_core: true }],
      collection_disabled: false, last_collection: none,
    },
    {
      record_id: SHOP_AWS, short_id: 'a1000000', kind: 'cloud_account', provider: 'aws', label: 'shop-aws', identity_confirmed: true,
      addresses: ['123456789012'], account: null, production: 'confirmed', counts_as_production: true,
      systems: [placement(SHOP, { regions: ['eu-west-1'] }), placement(PLATFORM)],
      ways: [withState(way({
        binding: 'cloud-shop-sso', config: '~/.aws/config', profile: 'shop-sso', region: 'eu-west-1', login: 'sso', login_command: 'aws sso login --profile shop-sso',
        command: 'aws --profile shop-sso --region eu-west-1', verified_at: ago(45),
      }), 'login_expired')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(45), this_core: true }],
      collection_disabled: false,
      last_collection: { runs: [{ collector: 'aws.identity', collected_at: ago(1500), complete: true, reported: 2 }], at: ago(1500), report: null, reported_at: null, reported_by: null },
    },
    {
      record_id: SHOP_AZURE, short_id: 'a1000000', kind: 'cloud_account', provider: 'azure', label: 'Shop production', identity_confirmed: true,
      addresses: [FAKE_SUB], account: null, production: null, counts_as_production: false,
      systems: [placement(SHOP, { resource_groups: ['shop-prod-rg', 'Shop-Shared(EU)'], tags: { env: 'prod' } })],
      ways: [withState(way({
        binding: `cloud-azure-${FAKE_SUB}`, config: '~/.azure/azureProfile.json', profile: FAKE_SUB, login: 'user',
        login_command: 'az login --tenant 00000000-0000-4000-8000-0000000000f1', command: `az --subscription ${FAKE_SUB}`, verified_at: ago(30),
      }), 'login_expired')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(30), this_core: true }],
      collection_disabled: false,
      last_collection: { runs: [{ collector: 'azure.identity', collected_at: ago(2000), complete: true, reported: 2 }, { collector: 'azure.aks', collected_at: ago(2000), complete: true, reported: 1 }], at: ago(2000), report: null, reported_at: null, reported_by: null },
    },
    {
      record_id: LAB_GCP, short_id: 'a1000000', kind: 'cloud_account', provider: 'gcp', label: 'demo-lab-123', identity_confirmed: true,
      addresses: ['demo-lab-123'], account: null, production: null, counts_as_production: false,
      systems: [placement(PLATFORM)],
      ways: [withState(way({
        binding: 'cloud-gcp-demo-lab-123', config: '~/.config/gcloud/configurations/config_lab', profile: 'demo-lab-123', login: 'user',
        command: 'gcloud --project demo-lab-123', verified_at: ago(8), identity: 'demo@example.test',
      }), 'ok')],
      gone_ways: [], other_cores: [], reachable_from: [{ instance: 'core-00000000000000000000000000000007', host: 'ws.example.test', account: 'demo', last_connected: ago(8), this_core: true }],
      collection_disabled: false,
      last_collection: { runs: [{ collector: 'gcp.identity', collected_at: ago(8), complete: true, reported: 2 }, { collector: 'gcp.gke', collected_at: ago(8), complete: true, reported: 0 }, { collector: 'gcp.instances', collected_at: ago(8), complete: true, reported: 3 }], at: ago(8), report: null, reported_at: null, reported_by: null },
    },
    {
      record_id: ARCHIVE_EU, short_id: 'c1000000', kind: 'cluster', provider: null, label: 'archive-eu', identity_confirmed: true,
      addresses: ['api.archive-eu.example.test:6443'], account: null, production: null, counts_as_production: false, systems: [], ways: [],
      gone_ways: [{ binding: 'k8s-archive', config: '~/.kube/config', context: 'archive', profile: null }],
      other_cores: [{ core: 'demo@jump.example.test (core-00000000000000000000000000000009)', config: '~/.kube/config', context: 'archive-eu', profile: null, region: null, state: 'ok', meaning: 'usable', verified_at: ago(2800) }],
      reachable_from: [], collection_disabled: false, last_collection: none,
    },
  ]
}

const FREE_CONTEXTS: FreeContext[] = [
  { config: '~/.kube/config', context: 'dev-kind', namespace: 'default', server: 'https://127.0.0.1:6443', current: false },
  { config: '~/.kube/config', context: 'old-lab', namespace: null, server: 'https://lab.example.test:6443', current: false },
]
const FREE_PROFILES: FreeProfile[] = [
  { provider: 'aws', config: '~/.aws/config', profile: 'sandbox', label: null, region: 'eu-central-1', login: 'sso', account: '210987654321', role: 'ReadOnly', disabled: false },
  { provider: 'azure', config: '~/.azure/azureProfile.json', profile: '00000000-0000-4000-8000-0000000000b2', label: 'Sandbox', region: null, login: 'user', account: '00000000-0000-4000-8000-0000000000b2', role: null, disabled: false },
  { provider: 'gcp', config: '~/.config/gcloud/configurations/config_sandbox', profile: 'demo-sandbox-456', label: 'sandbox', region: null, login: 'user', account: null, role: null, disabled: false },
]

/** The free profiles of a login of a large organisation, all names invented: `n` of them, 4 in 5 subscriptions of Azure, one
 *  in eight of those disabled. In the core's order: the disabled ones after everything that can be used. */
function manyProfiles(n: number): FreeProfile[] {
  const teams = ['Billing', 'Checkout', 'Data Platform', 'Forklift Telemetry', 'Identity', 'Kiosk', 'Logistics', 'Loyalty', 'Marketing Site', 'Observability', 'Payroll', 'Reporting', 'Search', 'Warehouse']
  const stages = ['Development', 'Production', 'Sandbox', 'Staging', 'Test']
  const all = Array.from({ length: n }, (_, i): FreeProfile => {
    const name = `${teams[i % teams.length]} ${stages[Math.floor(i / teams.length) % stages.length]} ${String(i + 1).padStart(4, '0')}`
    const slug = name.toLowerCase().replace(/ /g, '-')
    if (i % 10 === 8) return { provider: 'gcp', config: '~/.config/gcloud/configurations/config_default', profile: `demo-${slug}`, label: null, region: null, login: 'user', account: null, role: null, disabled: false }
    if (i % 10 === 9) return { provider: 'aws', config: '~/.aws/config', profile: slug, label: null, region: 'eu-central-1', login: 'sso', account: String(200000000000 + i), role: 'ReadOnly', disabled: false }
    const id = `00000000-0000-4000-8000-${(0xabc000 + i).toString(16).padStart(12, '0')}`
    return { provider: 'azure', config: '~/.azure/azureProfile.json', profile: id, label: name, region: null, login: 'user', account: id, role: null, disabled: i % 8 === 3 }
  })
  return [...all.filter((p) => !p.disabled), ...all.filter((p) => p.disabled)]
}


const ARCHIVE_EU = 'c1000000-0000-4000-8000-000000000003'
const SEL: Record<string, string> = { 'prod-eu': PROD_EU, 'staging-eu': STAGING_EU, 'shop-aws': SHOP_AWS, 'shop-azure': SHOP_AZURE, 'lab-gcp': LAB_GCP, 'archive-eu': ARCHIVE_EU }

/** The web panels inside a record (access-mock.ts keeps them, as the core keeps them with the other entries). */
export const recordPanels = { of: (_record: string): AccessEntry[] => [] }
/** A record as the core sends it. */
const sent = (row: TargetRow): TargetRow => structuredClone({ ...row, web_entries: recordPanels.of(row.record_id) })

export function targetsPreview(q: URLSearchParams) {
  const mode = q.get('targets') ?? 'none'
  const question = q.get('targetq')
  const refusal = q.get('targeterr')
  let rows: TargetRow[] = mode === 'empty' || mode === 'none' ? [] : fixtures()
  const shown = SEL[q.get('targetsel') ?? ''] ?? PROD_EU
  const asked = q.get('targetstate') as WayState | null
  if (asked) rows = rows.map((r) => (r.record_id === shown ? { ...r, ways: r.ways.map((w) => withState(w, asked)) } : r))
  if (q.get('targetways') === 'elsewhere') rows = rows.map((r) => (r.record_id === shown ? { ...r, ways: [], other_cores: r.ways.map((w) => ({ core: 'demo@jump.example.test (core-00000000000000000000000000000009)', config: w.config, context: w.context, profile: w.profile, region: w.region, state: 'ok', meaning: 'usable', verified_at: ago(2800) })) } : r))
  let freeContexts = mode === 'empty' || mode === 'none' ? [] : structuredClone(FREE_CONTEXTS)
  let freeProfiles = mode === 'empty' || mode === 'none' ? [] : [...structuredClone(FREE_PROFILES), ...manyProfiles(Number(q.get('targetsmany') ?? 0))]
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
    return sent(row)
  }
  const contact = () => {
    if (refusal === 'login') fail('target_login_expired', { message: 'the login has expired' })
    if (refusal === 'unreachable') fail('target_unreachable', { message: 'no answer' })
    if (refusal === 'tool') fail('target_tool_missing', { message: 'kubectl is not installed' })
  }

  /** The scope rules of the core: the whole record is said, never implied. */
  function scopeOf(row: TargetRow, raw: unknown): Scope {
    const s = (raw ?? {}) as Scope
    const parts = (s.namespaces?.length ?? 0) + (s.regions?.length ?? 0) + (s.resource_groups?.length ?? 0) + Object.keys(s.tags ?? {}).length
    if (!parts && !s.whole) fail('target_scope_required')
    if (parts && s.whole) fail('target_scope_invalid', { detail: 'a scope and the whole record together' })
    if (row.kind === 'cluster' && (s.regions?.length || Object.keys(s.tags ?? {}).length)) fail('target_scope_invalid', { detail: 'a cluster is divided by namespaces' })
    if (row.kind === 'cloud_account' && s.namespaces?.length) fail('target_scope_invalid', { detail: 'an account is divided by regions and tags' })
    if (s.resource_groups?.length && (row.kind !== 'cloud_account' || row.provider !== 'azure')) fail('target_scope_invalid', { detail: 'resource groups are for an Azure subscription', field: 'resource_groups' })
    if (s.resource_groups?.length && refusal === 'group') fail('target_scope_invalid', { detail: 'a resource group the core refused', field: 'resource_groups' })
    return s
  }

  function newRow(label: string, kind: TargetRow['kind'], context: string, server: string | null): TargetRow {
    created += 1
    const id = `c2000000-0000-4000-8000-${String(created).padStart(12, '0')}`
    return {
      record_id: id, short_id: id.slice(0, 8), kind, provider: kind === 'cloud_account' ? 'aws' : null, label, identity_confirmed: true,
      addresses: server ? [server.replace(/^https:\/\//, '')] : [], account: null,
      production: /prod/i.test(label) ? 'suggested' : null, counts_as_production: false, systems: [],
      ways: [withState(way({ binding: `k8s-${context}`, config: '~/.kube/config', context, server, command: `kubectl --context ${context}`, verified_at: new Date().toISOString() }), 'ok')],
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
    return { state: 'linked', record: sent(row), created: createdNew, identified, placement: placed }
  }

  function linkContext(a: Record<string, unknown>): LinkAnswer {
    const name = String(a.context)
    const free = freeContexts.find((c) => c.context === name) ?? fail('target_unknown_context', { message: 'unknown context' })
    contact()
    const decision = a.decision as { choice: string; recordId?: string } | undefined
    if (!decision && question && name === 'dev-kind') {
      const copy = question === 'restored' || question === 'tunnel' || question === 'tunnel-known' || question === 'unconfirmed'
      const records = question === 'several' ? [PROD_EU, STAGING_EU] : [STAGING_EU]
      return {
        state: 'undecided', refusal: question === 'rebuilt' ? 'cluster_rebuilt' : 'cluster_ambiguous', context: name, config: free.config,
        details: {
          // What each reason says is the same, differs or was not read: link_context in crates/kb-tools/src/kube_check.rs.
          reason: question === 'several' ? 'several' : copy ? 'restored_copy' : question === 'address' ? 'address_only' : 'rebuilt', records, address: free.server?.replace(/^https:\/\//, '') ?? '',
          same: question === 'several' ? [] : copy ? ['uid'] : ['address'],
          differs: question === 'restored' ? ['address', 'authority'] : question === 'tunnel' || question === 'unconfirmed' ? ['address'] : question === 'rebuilt' ? ['uid'] : [],
          not_read: question === 'address' ? ['uid', 'authority'] : question === 'tunnel' || question === 'tunnel-known' ? ['authority'] : [],
        },
        records: rows.filter((r) => records.includes(r.record_id)).map(sent),
      }
    }
    freeContexts = freeContexts.filter((c) => c !== free)
    if (decision?.choice === 'same') {
      const target = find(decision.recordId)
      const added = withState(way({ binding: `k8s-${name}`, config: free.config, context: name, server: free.server, command: `kubectl --context ${name}`, verified_at: new Date().toISOString() }), 'ok')
      return afterLink({ ...target, identity_confirmed: true, ways: [...target.ways, added] }, a, true, false)
    }
    return afterLink(newRow(String(a.name ?? name), 'cluster', name, free.server), a, true, true)
  }

  function linkProfile(a: Record<string, unknown>): LinkAnswer {
    const name = String(a.profile)
    const free = freeProfiles.find((p) => p.profile === name) ?? fail('target_unknown_profile', { message: 'unknown profile' })
    if (free.provider === 'aws' && !free.region && !a.region) fail('target_region_needed', { message: 'give a region' })
    contact()
    freeProfiles = freeProfiles.filter((p) => p !== free)
    created += 1
    const id = `a2000000-0000-4000-8000-${String(created).padStart(12, '0')}`
    const row: TargetRow = {
      record_id: id, short_id: id.slice(0, 8), kind: 'cloud_account', provider: free.provider, label: String(a.name ?? free.label ?? name), identity_confirmed: true,
      addresses: [free.provider === 'aws' ? (free.account ?? '') : name], account: null, production: null, counts_as_production: false, systems: [],
      ways: [withState(way({ binding: `cloud-${name}`, config: free.config, profile: name, region: String(a.region ?? free.region), login: free.login, command: `aws --profile ${name}`, verified_at: new Date().toISOString() }), 'ok')],
      gone_ways: [], other_cores: [], reachable_from: [], collection_disabled: off, last_collection: { runs: [], at: null, report: null, reported_at: null, reported_by: null },
    }
    return afterLink(row, a, true, true)
  }

  function report(row: TargetRow): CollectionReport {
    const sec = (n: number) => Math.round(n * 100) / 100
    const ran = (collector: string, n: Partial<CollectionReport['collectors'][number]>) => ({ collector, status: 'run', complete: true, added: 0, superseded: 0, unchanged: 0, gone: 0, to_confirm: 0, secrets: 0, seconds: 0.6, ...n })
    return {
      record: row.record_id, label: row.label, outcome: row.kind === 'cluster' ? 'partial' : 'collected', message: 'collected', seconds: sec(1.4),
      collectors: row.kind === 'cluster'
        ? [ran('k8s.identity', { unchanged: 3 }), ran('k8s.workloads', { added: 3, superseded: 1, unchanged: 37 }), { ...ran('k8s.gitops', {}), status: 'failed', complete: false, reason: 'not readable' }, { ...ran('k8s.entry', {}), status: 'skipped' }]
        : [ran('aws.identity', { unchanged: 2 }), ran('aws.eks', { added: 1 })],
      ...(row.kind === 'cluster' ? {} : { clusters_linked: 1 }),
      commands: row.ways.slice(0, 1).flatMap((w) => [{ command: `${w.command} ${w.context ? 'version -o json' : 'sts get-caller-identity'}`, outcome: 'ok', seconds: 0.4 }, { command: `${w.command} ${w.context ? 'get deployments,statefulsets -A -o name' : 'eks list-clusters'}`, outcome: 'ok', seconds: 0.5 }]),
    }
  }

  function handle(cmd: string, a: Record<string, unknown>): { value: unknown } | undefined {
    switch (cmd) {
      case 'registry_targets_list': {
        if (mode === 'fail') fail('registry_unavailable')
        const view: TargetsView = {
          core: CORE, kube: mode !== 'none', aws: mode !== 'none', azure: mode !== 'none', gcp: mode !== 'none', records: rows.map(sent), records_total: rows.length,
          contexts_free: structuredClone(freeContexts), profiles_free: structuredClone(freeProfiles),
          problems: mode === 'empty' || mode === 'none' ? [] : [{ tool: 'kubeconfig', config: '~/.kube/broken.yaml', state: 'unreadable' }, { tool: 'gcloud', config: '~/.config/gcloud/configurations/config_old', state: 'tool_missing' }], left_out: 0,
        }
        return { value: view }
      }
      // Unlinking a way: the same command as retiring a way into a host.
      case 'kb_access_retire': {
        const row = rows.find((r) => r.record_id === a.hostId)
        if (!row || a.protocol === 'web') return undefined
        const was = row.ways.find((w) => w.binding === a.id)
        if (was?.context) freeContexts = [...freeContexts, { config: was.config, context: was.context, namespace: null, server: was.server, current: false }]
        put({ ...row, ways: row.ways.filter((w) => w.binding !== a.id), gone_ways: row.gone_ways.filter((w) => w.binding !== a.id) })
        return { value: {} }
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
        if (off) return { value: { outcome: 'collection_disabled', contexts: [], profiles: [], record: sent(row) } }
        if (!row.ways.length) return { value: { outcome: 'no_way_in', contexts: [], profiles: [], record: sent(row) } }
        if (a.binding && !row.ways.some((w) => w.binding === a.binding)) fail('target_no_such_way')
        contact()
        return {
          value: {
            outcome: 'checked', record: sent(row),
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
        return { value: { record: sent(row), confirm_name: row.label, systems: row.systems.map((p) => p.system), notes: 2, facts: 40, ways: row.ways.length, issues: null } }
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

  // ---- the registry's lists (kb-mock.ts) have the same records as rows with a `kind`

  const on = mode !== 'none' && mode !== 'empty'
  const rowOf = (r: TargetRow): HostRow => ({
    host_id: r.record_id, short_id: r.short_id, kind: r.kind, machine_name: null, given_name: r.label, address: r.addresses[0] ?? null, addresses: r.addresses,
    first_seen: ago(90_000), last_seen: ago(12), system_ids: r.systems.map((p) => p.system.id), duplicate_of: [],
    reachable_from: r.reachable_from.map(({ instance, host, account, last_connected }) => ({ instance, host, account, last_connected })), connected: false, added_by_agent: null, added_by_person: null,
  })
  const hosts = (): HostRow[] => rows.map(rowOf)
  const systems: Omit<SystemRow, 'hosts'>[] = on ? [{ id: PLATFORM.id, name: PLATFORM.name, prefix: PLATFORM.prefix, areas: ['infrastructure'], created_at: ago(400_000), created_by: 'alice' }] : []

  const until = async (fn: () => unknown, ms = 5000) => {
    const end = performance.now() + ms
    while (!fn() && performance.now() < end) await new Promise((r) => setTimeout(r, 30))
  }
  const el = <T extends HTMLElement>(testid: string) => document.querySelector<T>(`[data-testid=${testid}]`)
  const fill = (testid: string, v: string) => {
    const i = el<HTMLInputElement>(testid)
    if (!i) return
    i.value = v
    i.dispatchEvent(new Event(i.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }))
  }
  /** Types in the search of the link dialog; an empty text opens the whole list. */
  async function searchTarget(typed: string): Promise<void> {
    const field = el<HTMLInputElement>('target-link-what')
    if (!field) return
    field.focus()
    if (typed) fill('target-link-what', typed)
    else field.click()
    await until(() => el('target-link-what-option') || (typed && el('target-link-what-count')?.textContent))
    await nextTick()
  }
  async function pickTarget(typed: string, value?: string): Promise<void> {
    await searchTarget(typed)
    const options = [...document.querySelectorAll<HTMLElement>('[data-testid=target-link-what-option]')]
    ;(value ? options.find((o) => o.dataset.value === value) : options[0])?.click()
    await nextTick()
  }
  function scrollPage(testid: string): void {
    const page = el('kb-detail')
    const at = el(testid)
    if (page && at) page.scrollTop += at.getBoundingClientRect().top - page.getBoundingClientRect().top - 8
  }

  async function scenario(): Promise<void> {
    const act = q.get('targetdo')
    if (act === 'toast') {
      // An agent linked a cluster while the Systems view was closed.
      void emit('registry_host_observed', { ...rowOf(rows[0]!), added_by_agent: { agent: 'claude:conv-demo-0001', at: new Date().toISOString(), why: 'The checkout runs there.' }, system_ids: [], lookup: { state: 'unknown' } })
      await until(() => el('toast-agent-added'))
      return
    }
    if (q.get('view') !== 'kb') return
    await until(() => kb.loaded)
    const sel = SEL[q.get('targetsel') ?? '']
    if (sel) {
      selectTarget({ kind: 'host', id: sel })
      await until(() => el('target-ways') && !kb.detailLoading)
    }
    if (!act) return
    const head = () => document.querySelector<HTMLElement>('.kb-detail-head')
    const row = (testid: string) => document.querySelector<HTMLElement>(`[data-testid=${testid}]`)
    await until(() => el('kb-free-link') || el('kb-targets') || el('target-ways'))
    if (act === 'check') {
      el('target-check')?.click()
      await until(() => el('kb-status'))
    } else if (act === 'collect' || act === 'commands') {
      el('target-collect')?.click()
      await until(() => el('target-report') || el('target-collect-problem'))
      if (act === 'commands') el<HTMLDetailsElement>('target-commands')!.open = true
      await nextTick()
      scrollPage('target-collection')
    } else if (act === 'unplace') {
      pressInRowMenu(row('target-placement'), 'target-unplace')
      await until(() => el('kb-status'))
    } else if (act === 'unlink') {
      pressInRowMenu(row('target-way'), 'target-way-unlink')
      await until(() => el('kb-status'))
    } else if (act === 'production') {
      el('target-production-confirm')?.click()
      await until(() => el('kb-status'))
    } else if (act === 'place' || act.startsWith('scope')) {
      if (act === 'place') el('target-place')?.click()
      else pressInRowMenu(row('target-placement'), 'target-scope-change')
      await until(() => el('target-place-dialog'))
      if (act === 'place') {
        fill('target-place-system', kb.systems.find((s) => !rows.find((r) => r.record_id === sel)?.systems.some((p) => p.system.id === s.id))?.id ?? '')
        await nextTick()
      }
      if (act === 'scope-bad') {
        // A name ending in a dot, typed and left in the input: Save adds it, and the form refuses it at the field.
        fill('scope-groups', 'shop-legacy.')
        el('target-place-ok')?.click()
        await until(() => el('scope-groups-error'))
      }
    } else if (act === 'delete' || act === 'delete-typed') {
      pressInRowMenu(head(), 'target-delete-open')
      await until(() => el('target-delete-name'))
      if (act === 'delete-typed') fill('target-delete-name', rows.find((r) => r.record_id === sel)?.label ?? '')
    } else if (act.startsWith('link')) {
      if (act === 'link-again') el('target-way-decide')?.click()
      else (act === 'link-add' ? el('kb-target-add') : (el('kb-free-link') ?? el('kb-target-link')))?.click()
      await until(() => el('target-link'))
      if (act === 'link-add') await pickTarget('', `r:${STAGING_EU}`)
      // `targetpick=<text>`: what is typed in the search, its first match taken; `targetsearch=<text>`: only typed.
      const pick = q.get('targetpick')
      if (pick) await pickTarget(pick)
      const search = q.get('targetsearch')
      if (search !== null) await searchTarget(search)
      if (act === 'link-errors') fill('target-link-system', SHOP.id)
      await nextTick()
      if (['link-question', 'link-answered', 'link-errors', 'link-refused'].includes(act)) {
        el('target-link-ok')?.click()
        await until(() => el<HTMLElement>('target-link')?.dataset.step === 'question' || el('scope-namespaces-error') || el('target-link-problem') || el('kb-status'))
      }
      if (act === 'link-answered') {
        el('target-link-ok')?.click()
        await until(() => el('target-question-error'))
      }
    }
    await nextTick()
  }

  /** An agent linked a context: it is no longer free. The caller tells the window that the knowledge base changed. */
  const linkedElsewhere = (context: string) => void (freeContexts = freeContexts.filter((c) => c.context !== context))

  return { handle, hosts, systems, scenario, linkedElsewhere }
}
