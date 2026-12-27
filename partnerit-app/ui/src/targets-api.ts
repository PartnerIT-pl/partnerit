// Typed wrappers of the commands of the core for Kubernetes clusters and cloud accounts (job-iwj4.13). The contract is
// the top comment of crates/services/src/registry_targets.rs; nothing here adds to it. Answers are snake_case, arguments
// camelCase. Every command goes to the core whose registry the view shows (`core` null: the active one).
//
// Rules the screens keep: listing contacts nothing; linking, checking and collecting contact the cluster or the
// account and only on the person's action; an empty scope is the whole record and must be chosen (`scope.whole`);
// a production mark only counts when it is `confirmed` (`counts_as_production`).
//
// To unlink a context or a profile from a record use `accessApi.retire(recordId, way.protocol, way.binding, core)` of
// access.ts with the protocol `k8s` (a context) or `cloud` (a profile); linking it again brings it back.
// The collection of a cluster or an account is switched off and on with `kbApi` settings (`kb_settings_set`).
import { invoke } from '@tauri-apps/api/core'
import type { AccessEntry } from './access'

export type TargetKind = 'cluster' | 'cloud_account'
export type ProductionMark = 'suggested' | 'confirmed'

/** `ok`, `login_expired`, `unreachable`, `moved`, `ambiguous`, `needs_person`, `tool_missing`, `failed`; null: never checked. */
export type WayState = 'ok' | 'login_expired' | 'unreachable' | 'moved' | 'ambiguous' | 'needs_person' | 'tool_missing' | 'failed'
/** What the state means for the person; `do_not_use` is a moved or an ambiguous cluster. */
export type WayMeaning = 'usable' | 'needs_login' | 'needs_person' | 'not_reached' | 'tool_missing' | 'do_not_use' | 'failed' | 'not_checked'

export interface SystemRef {
  id: string
  name: string
  prefix: string
}

/** A cluster has `namespaces`, an account `regions` and `tags`; `whole` means the whole record (nothing is listed). */
export interface Scope {
  namespaces?: string[]
  regions?: string[]
  /** Only for an Azure subscription: a resource is in the scope when it is in any of these groups (and has every tag).
   *  Absent when there are none (job-b3i6). */
  resource_groups?: string[]
  tags?: Record<string, string>
  /** Must be true, with no parts, to say "the whole record"; an empty scope without it is `target_scope_required`. */
  whole?: boolean
}

export interface PlacementView {
  system: SystemRef
  namespaces: string[]
  regions: string[]
  /** Only for an Azure subscription; absent when there are none. */
  resource_groups?: string[]
  tags: Record<string, string>
  whole: boolean
  production: ProductionMark | null
  counts_as_production: boolean
}

/** A context or a profile of THIS core that reaches the record. */
export interface Way {
  /** The id of the access entry: pass it as `binding` to `check` and to `accessApi.retire`. */
  binding: string
  config: string
  context: string | null
  server: string | null
  profile: string | null
  region: string | null
  login: string | null
  /** Only for an expired SSO login: what the person runs in a terminal. PartnerIT never starts it. */
  login_command: string | null
  command: string
  state: WayState | null
  meaning: WayMeaning
  verified_at: string | null
  identity: string | null
  rights: string | null
  client_version: string | null
}

export interface GoneWay {
  binding: string
  config: string
  context: string | null
  profile: string | null
}

/** A way of another core. */
export interface OtherWay {
  core: string
  config: string | null
  context: string | null
  profile: string | null
  region: string | null
  state: WayState | null
  meaning: WayMeaning
  verified_at: string | null
}

export interface ReachView {
  instance: string
  host: string
  account: string
  last_connected: string
  this_core: boolean
}

export interface RunView {
  collector: string
  collected_at: string
  complete: boolean
  reported: number
}

export interface CommandRun {
  command: string
  outcome: string
  seconds: number
}

export interface CollectorOutcome {
  collector: string
  status: string
  reason?: string
  complete?: boolean
  added: number
  superseded: number
  unchanged: number
  gone: number
  to_confirm: number
  secrets: number
  seconds: number
}

/** The report of one collection (`registry_target_collect`); `clusters_linked` only for an account. */
export interface CollectionReport {
  record: string
  label: string
  check?: WayCheck
  outcome: 'collected' | 'partial' | 'nothing_to_run' | 'disabled' | 'not_collected'
  message: string
  collectors: CollectorOutcome[]
  commands: CommandRun[]
  clusters_linked?: number
  seconds: number
}

export interface LastCollection {
  /** Kept in the knowledge base: when each collector last ran. */
  runs: RunView[]
  at: string | null
  /** The last report of this core since it started (every command it ran); null before the first collection. */
  report: CollectionReport | null
  reported_at: string | null
  reported_by: 'person' | 'agent' | null
}

export interface EksAccount {
  record: string
  account: string
  cluster: string
  region: string
}

export interface TargetRow {
  record_id: string
  short_id: string
  kind: TargetKind
  provider: 'aws' | 'azure' | 'gcp' | null
  label: string
  identity_confirmed: boolean
  addresses: string[]
  /** The account of an EKS cluster. */
  account: EksAccount | null
  /** The mark of the record; only `confirmed` counts. */
  production: ProductionMark | null
  counts_as_production: boolean
  systems: PlacementView[]
  ways: Way[]
  gone_ways: GoneWay[]
  other_cores: OtherWay[]
  /** The web pages recorded behind a tunnel into the record; absent from a core of an earlier version. They are changed
   *  like a host's ways in (access.ts `accessApi`), with the record's id. */
  web_entries?: AccessEntry[]
  reachable_from: ReachView[]
  collection_disabled: boolean
  last_collection: LastCollection
}

export interface FreeContext {
  config: string
  context: string
  namespace: string | null
  server: string | null
  current: boolean
}

export interface FreeProfile {
  /** `aws`, `azure` or `gcp` (job-n7uc, job-ip5j). */
  provider: 'aws' | 'azure' | 'gcp'
  config: string
  /** AWS: the profile; Azure: the subscription's id; Google Cloud: the project's id. */
  profile: string
  /** Azure: the subscription's name; Google Cloud: the gcloud configuration that names the project. */
  label: string | null
  region: string | null
  login: string
  /** The account that the file names: for AWS its number, for Azure the subscription's id again; Google Cloud: none. */
  account: string | null
  role: string | null
  /** Its file says that it cannot be used now (an Azure subscription). The core sends these last. */
  disabled: boolean
}

export interface FileTrouble {
  tool: 'kubeconfig' | 'aws' | 'az' | 'gcloud'
  config: string
  state: 'tool_missing' | 'unreadable'
}

export interface TargetsView {
  core: string
  kube: boolean
  aws: boolean
  /** This core has `az` and its profile file, `gcloud` and its configurations. */
  azure: boolean
  gcp: boolean
  records: TargetRow[]
  records_total: number
  contexts_free: FreeContext[]
  profiles_free: FreeProfile[]
  problems: FileTrouble[]
  left_out: number
}

export interface ContextLink {
  context: string
  config?: string
  name?: string
  systemId?: string
  /** Required with `systemId`, refused without it. */
  scope?: Scope
  decision?: Decision
}

export interface ProfileLink {
  /** `aws` (the default), `azure` (`profile` is a subscription's id) or `gcp` (a project's id). */
  provider?: 'aws' | 'azure' | 'gcp'
  profile: string
  region?: string
  name?: string
  systemId?: string
  scope?: Scope
}

/** The answer to the question of a rebuilt or an ambiguous cluster: the same call again with it. */
export type Decision = { choice: 'same'; recordId: string } | { choice: 'another' }

export interface Undecided {
  reason: 'rebuilt' | 'restored_copy' | 'address_only' | 'several'
  records: string[]
  address: string
  /** What is the same and what differs: `address`, `uid`, `authority`. An authority that was read and has nothing to be
   *  compared with is in none of the lists (crates/kb-tools/src/kube_check.rs). */
  same: string[]
  differs: string[]
  not_read: string[]
}

export type LinkAnswer =
  | { state: 'linked'; record: TargetRow; created: boolean; identified: boolean; placement: 'placed' | 'already' | null }
  | { state: 'undecided'; refusal: 'cluster_rebuilt' | 'cluster_ambiguous'; context: string; config: string | null; details: Undecided; records: TargetRow[] }

export interface WayCheck {
  config: string
  context?: string
  profile?: string
  record: string
  state: string
  message: string
}

export interface CheckAnswer {
  outcome: 'checked' | 'collection_disabled' | 'no_way_in'
  contexts: WayCheck[]
  profiles: WayCheck[]
  record: TargetRow
}

export interface CollectAnswer {
  report: CollectionReport
  record: TargetRow
}

export interface TargetDeleteInfo {
  record: TargetRow
  /** The name the person types to confirm. */
  confirm_name: string
  systems: SystemRef[]
  notes: number
  facts: number
  ways: number
  issues: number | null
}

export interface TargetDeleted {
  record: string
  short_id: string
  kind: TargetKind
  systems: string[]
  removed: { facts: number; notes: number }
  issues_untied: number
  issues_failed: number
  problems: string[]
}

const on = (core: string | null) => (core ? { coreId: core } : {})

/** Error codes (all in the `errors` catalogue): `target_scope_required`, `target_scope_invalid`, `target_already_placed`,
 *  `target_not_placed`, `target_no_such_way`, `target_name_mismatch`, `registry_scope_required`, `registry_not_a_target`,
 *  `registry_unknown_host`, `registry_unknown_system`, and for a contact `target_tool_unavailable`, `target_unknown_context`,
 *  `target_unknown_profile`, `target_needs_file`, `target_tool_missing`, `target_file_unreadable`, `target_login_expired`,
 *  `target_needs_person`, `target_unreachable`, `target_region_needed`, `target_bad_region`, `target_no_way_in`,
 *  `target_not_in_system`, `target_failed`. */
export const targetsApi = {
  /** Contacts nothing; with `discover` (default) the configuration files are read first, offline. */
  list: (core: string | null = null, discover = true) => invoke<TargetsView>('registry_targets_list', { discover, ...on(core) }),
  linkContext: (input: ContextLink, core: string | null = null) => invoke<LinkAnswer>('registry_context_link', { ...input, ...on(core) }),
  linkProfile: (input: ProfileLink, core: string | null = null) => invoke<LinkAnswer>('registry_profile_link', { ...input, ...on(core) }),
  place: (recordId: string, systemId: string, scope: Scope, core: string | null = null) => invoke<TargetRow>('registry_target_place', { recordId, systemId, scope, ...on(core) }),
  /** Replaces the scope, also with a narrower one. */
  setScope: (recordId: string, systemId: string, scope: Scope, core: string | null = null) => invoke<TargetRow>('registry_target_scope_set', { recordId, systemId, scope, ...on(core) }),
  unplace: (recordId: string, systemId: string, core: string | null = null) => invoke<TargetRow>('registry_target_unplace', { recordId, systemId, ...on(core) }),
  /** `systemId` null: the mark of the record; else that of its placement. `false` removes the mark or the suggestion. */
  setProduction: (recordId: string, systemId: string | null, production: boolean, core: string | null = null) =>
    invoke<TargetRow>('registry_target_production_set', { recordId, production, ...(systemId ? { systemId } : {}), ...on(core) }),
  /** Contacts the record through `binding`, or through at most three of its ways. */
  check: (recordId: string, binding: string | null = null, core: string | null = null) => invoke<CheckAnswer>('registry_target_check', { recordId, ...(binding ? { binding } : {}), ...on(core) }),
  collect: (recordId: string, systemId: string | null = null, core: string | null = null) => invoke<CollectAnswer>('registry_target_collect', { recordId, ...(systemId ? { systemId } : {}), ...on(core) }),
  deleteInfo: (recordId: string, core: string | null = null) => invoke<TargetDeleteInfo>('registry_target_delete_info', { recordId, ...on(core) }),
  delete: (recordId: string, confirmName: string, core: string | null = null) => invoke<TargetDeleted>('registry_target_delete', { recordId, confirmName, ...on(core) }),
}
