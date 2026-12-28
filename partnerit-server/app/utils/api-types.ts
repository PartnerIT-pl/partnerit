// The answers of the server's API as the pages read them (the handlers under server/api document them). The pages treat
// every field that an older application may not upload as optional or nullable, and draw nothing in its place.

/** A user or a device: the identifier, and the name while the account or the device still exists. */
export interface Named {
  id: string
  name: string | null
}

/**
 * A device (a core) as the manager and registry views name it: the host and account it reported when it registered. `host` and `account` are untrusted labels.
 */
export interface NamedDevice extends Named {
  host?: string | null
  account?: string | null
}

/** The core that wrote an audit record, as the core reported it in the record's context. Untrusted labels. */
export interface CoreContext {
  instance: string | null
  host: string | null
  account: string | null
}

export interface Page<T> {
  v: number
  items: T[]
  page: number
  limit: number
  total: number
  sort: string
  order: 'asc' | 'desc'
}

// ---- incidents ----
/** The lines around a detection, the secret replaced by its marker. `marker` counts UTF-16 code units: `text.slice(start, end)`. */
export interface IncidentExcerpt {
  text: string
  marker: { start: number; end: number }
  /** Number of the first line of `text` in the file, 1-based; null when unknown. */
  first_line: number | null
  cut_start: boolean
  cut_end: boolean
}

export interface IncidentRow {
  device: Named | null
  incident_id: string
  uploaded_by: Named | null
  /** open, confirmed, dismissed, or rejected (the intake refused the item: only the identity is known). */
  state: string
  rejected_rule: string | null
  detected_at: string | null
  received_at: string | null
  route: string | null
  rule: string | null
  secret_type: string | null
  user: string | null
  conversation: string | null
  system: string | null
  /** The registry's name for `system` and `host`; null when unknown or when the caller may not read it. */
  system_name?: string | null
  /** The caller may not read the system, so its name is not given. */
  system_name_hidden?: boolean
  /** Another system the caller may read has the same name; `system_workspace` (an identifier, null: none) tells them apart. */
  system_namesake?: boolean
  system_workspace?: string | null
  host: string | null
  host_name?: string | null
  /** What `host` is, from the registry; null when unknown or when the caller may not read it. */
  host_kind?: RecordKind | null
  session: string | null
  origin: { kind: string | null; tool: string | null } | null
  occurrences: number | null
  reached: { model: string | null; host: string | null; disk: string | null } | null
  /**
   * The application's offline check of the secret's format when it was detected: can the string be a real token?
   * `valid` does not mean that the credential works. Null for incidents of versions without the check.
   */
  format: 'valid' | 'invalid' | 'expired' | 'unknown' | null
  /** The agent's tool that read or wrote the text (`Read`, `Bash`, ...); null for incidents recorded before 2026-12-17. */
  agent_tool?: string | null
  /** What became of the agent's command that held the secret, when the incident was recorded; `held` stays after the decision. Null for other incidents and older versions. */
  command?: 'ran' | 'held' | 'refused' | null
  /** The file or the command the incident is about. */
  subject?: { kind: 'file' | 'command'; text: string } | null
  /** Whether the detail has an excerpt (the list says only this). */
  has_excerpt?: boolean
  /** Detail only. */
  excerpt?: IncidentExcerpt | null
  /** Detail only, without an excerpt: no_range, not_checked, nothing_read, unreliable, too_many, other; other values are possible (a later version). */
  excerpt_missing?: string | null
  /** Detail only: the person who allowed a blocked message with the value, and when it was sent to the model; null for any other incident. */
  sent_with_consent?: { by: string; at: string } | null
  decided_by: string | null
  decided_at: string | null
}

export interface IncidentHistoryEntry {
  number: number
  kind: string
  received_at: string | null
  state: string | null
  by: string | null
  at: string | null
  rejected_rule: string | null
}

export interface IncidentDetail {
  v: number
  incident: IncidentRow
  history: IncidentHistoryEntry[]
}

export interface Count {
  key: string | null
  count: number
}

export interface IncidentSummary {
  v: number
  from: string | null
  to: string | null
  total: number
  occurrences: number
  by_state: Count[]
  by_rule: Count[]
  by_route: Count[]
  by_user: Count[]
  by_system: Count[]
}

// ---- audit ----
export interface AuditRow {
  device: NamedDevice | null
  number: number
  seq: number | null
  ts: string | null
  received_at: string | null
  kind: string | null
  user: string | null
  conversation: string | null
  system: string | null
  /** The registry's name for `system` and `host`; null when unknown or when the caller may not read it. */
  system_name?: string | null
  /** The caller may not read the system, so its name is not given. */
  system_name_hidden?: boolean
  /** Another system the caller may read has the same name; `system_workspace` (an identifier, null: none) tells them apart. */
  system_namesake?: boolean
  system_workspace?: string | null
  host: string | null
  host_name?: string | null
  /** The server the record is about: `host` or `host:port`; null for a record written before the field existed. */
  server?: string | null
  session: string | null
  tool: string | null
  outcome: string | null
  hash: string | null
  /** The application withheld the content of the record itself: `oversized` or `secret`. */
  withheld: string | null
  /** The intake refused the record: the rule it broke. */
  rejected_rule: string | null
  /** The core that wrote the record; null when the record names none. */
  core?: CoreContext | null
  uploaded_by: Named | null
}

export interface AuditDetail {
  v: number
  record: AuditRow
  payload: (Record<string, unknown> & { prev?: string; data?: unknown }) | null
  chain_break: { reason: string } | null
}

export interface ChainRow {
  device: Named | null
  owner: Named | null
  stored: number
  continuous_to: number
  intact: boolean
  breaks: Array<{ number: number; reason: string }>
  break_count: number
  head: string | null
}

// ---- issues ----
export interface IssueRow {
  device: Named | null
  database_id: string
  system_id: string | null
  /** The registry's name of the system; null when unknown or not readable by the caller. */
  system_name?: string | null
  /** The caller may not read the system, so its name is not given. */
  system_name_hidden?: boolean
  /** Another system the caller may read has the same name; `system_workspace` (an identifier, null: none) tells them apart. */
  system_namesake?: boolean
  system_workspace?: string | null
  prefix: string | null
  issue_id: string
  /** Null when the application withheld the issue's content. */
  title: string | null
  status: string | null
  priority: number | null
  type: string | null
  assignee: string | null
  labels: string[]
  created_by: string | null
  created_at: string | null
  updated_at: string | null
  closed_at: string | null
  deleted: boolean
  uploaded_by: Named | null
}

export interface IssueEvent {
  number: number
  received_at: string | null
  seq: number | null
  ts: string | null
  op: string | null
  actor: string | null
  record: unknown
  withheld: string | null
  rejected_rule: string | null
}

/** Where a deleted issue went with its moved host. `available`: its copy is on this server and the caller may read it. */
export interface IssueMovedTo {
  system_id: string
  system_name: string | null
  system_namesake: boolean
  system_workspace: string | null
  database_id: string
  issue_id: string
  available: boolean
}

export interface IssueDetail {
  v: number
  issue: IssueRow
  /** Null when no move took the issue, or when the caller may not read the system it went to; absent from an older server. */
  moved_to?: IssueMovedTo | null
  database: { database_id: string; system_id: string | null; scope: string | null; prefix: string | null; journal_position: number | null; last_export_id: string | null } | null
  events: { items: IssueEvent[]; page: number; limit: number; total: number; order: 'asc' | 'desc' }
}

// ---- knowledge base ----
/** One live workspace of GET /api/manager/knowledge/workspaces. */
export interface WorkspaceRow {
  workspace_id: string
  name: string
  parent_id: string | null
  /** The names from the top level down to this one. */
  path: string[]
  created_by: string | null
  created_at: string | null
}

export interface SystemRow {
  system_id: string
  /** From the registry of systems; absent or null when no application uploaded a registry entry for the system. */
  name?: string | null
  /** Another system the caller may read has the same name. */
  namesake?: boolean
  prefix?: string | null
  /** The system groups (areas), in the system's order; absent when no application uploaded a registry entry. */
  areas?: string[]
  /** The workspace the system is in (an identifier); null for none, absent from an older server. */
  workspace?: string | null
  collision?: boolean | null
  unassigned: boolean
  first_seen_at: string | null
  last_seen_at: string | null
  /** The machines of the system. */
  hosts: number
  /** Its clusters and cloud accounts; absent from an older server, which counted them among the hosts. */
  records?: number
  current_facts: number
  documents: number
  notes: number
}

export interface Fingerprint {
  kind: string
  algorithm: string | null
  value: string
}

export type RecordKind = 'host' | 'cluster' | 'cloud_account'

/** A system's part of a cluster (namespaces) or an account (regions, resource groups of an Azure subscription, tags); nothing listed is the whole record. */
export interface RecordScope {
  namespaces: string[]
  regions: string[]
  tags: Record<string, string>
  /** Of an Azure subscription: a resource is in any of them. */
  resource_groups?: string[]
}

export type Mark = 'suggested' | 'confirmed' | null

/** What a row says of a record that is a cluster or a cloud account; a machine has the kind `host` and no more. */
export interface TargetFields {
  kind?: RecordKind
  provider?: string | null
  identity?: 'confirmed' | 'not_confirmed' | null
  authorities?: string[]
  /** The part of the record that this system has. */
  scope?: RecordScope | null
  /** The marks "production" of the whole record and of this placement; only `confirmed` counts. */
  production?: { record: Mark; placement: Mark; confirmed: boolean } | null
}

export interface HostRow extends TargetFields {
  host_id: string
  machine_name?: string | null
  given_name?: string | null
  addresses?: string[] | null
  fingerprints?: Fingerprint[] | null
  first_seen_at: string | null
  last_seen_at: string | null
  current_facts: number
  /** Every system this host is placed in, in the order they were added (this one included). */
  system_ids?: string[]
  /** Other records of the same machine placed in other systems (information, not a collision). */
  shared?: RegistryShared[]
  /** How many other systems hold this machine that the reader may not read; absent from an older server. */
  hidden_systems?: number
  /** Clones: records with the same SSH host key or RDP certificate under another machine name; absent from an older server. */
  duplicate_of?: DuplicateOf[]
}

/** A clone of a host record (job-7t6): named when the reader may read it, otherwise only counted. */
export type DuplicateOf = { host_id: string; machine_name: string; kinds: string[] } | { hidden: true; kinds: string[] }

/** A fact an agent recorded during its work: what it was learned from (basis), over which channel and session, by whom. */
export interface AgentFact {
  fact_id: string
  value: FactValueType
  subject: string | null
  /** `ssh`, `rdp`, `web`, ...; open to new names. */
  channel: string
  session: string | null
  basis: string
  /** `<cli>:<conversation>`. */
  author: string
  recorded_at: string | null
  /** The core that uploaded it; it may be another core than the one of the collected fact. */
  device: Named | null
  uploaded_by: Named | null
  /** As `other_reporter` of a fact, for the person who sent this one. */
  other_reporter?: boolean
}

export type FactValueType = string | number | boolean | string[] | null

/** Where one value of an access entry comes from. */
export type AccessSourceKind = 'person' | 'configuration' | 'connection' | 'agent'

/** A fact that gives a field of an access entry. */
export interface AccessSource {
  field: string
  kind: AccessSourceKind
  value: FactValueType
  date: string
  basis: string | null
  confidence: string | null
  fact_id: string
  author: string | null
  gone_at: string | null
}

/** One way into a host (GET .../systems/<id>/access): the winning value of each field and every source. */
export interface AccessEntry {
  protocol: string
  id: string
  address: string | null
  port: number | null
  display: number | null
  url: string | null
  product: string | null
  label: string | null
  account: string | null
  domain: string | null
  via: string | null
  /** The forward of a web panel: the path and port behind the tunnel; absent from an older server. */
  kubernetes?: string | null
  aws_ssm?: string | null
  gcp_iap?: string | null
  azure_bastion?: string | null
  /** A serial port of a core's computer; absent from an older server. */
  core?: string | null
  serial_port?: string | null
  line?: string | null
  reached_from: string[]
  last_used: string | null
  retired: boolean
  sources: AccessSource[]
  winner: AccessSourceKind | null
  conflict: boolean
  differs: Array<{ field: string; value: FactValueType; kind: AccessSourceKind; date: string; basis: string | null }>
  outdated: { reason: 'gone'; since: string } | null
  needs_confirmation: boolean
  updated: string
  /** Only for the protocols `k8s` and `cloud`: how one core reaches a cluster or an account. */
  binding?: AccessBinding | null
}

/** The context or the profile of one core, with its state at the last check. */
export interface AccessBinding {
  core: string | null
  config: string | null
  context: string | null
  server: string | null
  profile: string | null
  region: string | null
  identity: string | null
  login: string | null
  rights: string | null
  client_version: string | null
  state: string | null
  verified_at: string | null
}

export interface HostAccess {
  host_id: string
  kind?: RecordKind
  provider?: string | null
  machine_name: string | null
  /** The name a person gave the machine, to show instead of `machine_name`; absent from an older server. */
  given_name?: string | null
  entries: AccessEntry[]
}

export interface Fact {
  /** `collected`: a collector's fact (it wins for display); `agent`: a key only an agent recorded. */
  source?: 'collected' | 'agent'
  /** The agent's fact of the same host and key, when there is one. */
  agent?: AgentFact | null
  /** The agent's value differs from the collector's current one; `collected_value` is then the collector's value. */
  conflict?: boolean
  collected_value?: FactValueType
  fact_id: string
  host_id: string | null
  host_name?: string | null
  /** The current version of its host and key (older versions are listed with `history=1` and are not). */
  current?: boolean
  key: string
  value: FactValueType
  collector: string | null
  command: string | null
  collected_at: string | null
  confidence: string | null
  supersedes: string | null
  gone_at: string | null
  device: Named | null
  uploaded_by: Named | null
  /** The sender (`uploaded_by`) reported neither the host nor the system first; absent from an older server. */
  other_reporter?: boolean
}

export interface DocumentRow {
  document_id: string
  versions: number
  notes: number
  latest: { version: number; at: string | null; sha256: string | null; bytes: number | null } | null
}

export interface SystemDetail {
  v: number
  system: SystemRow
  hosts: HostRow[]
  facts: { total: number; limit: number; items: Fact[] }
  documents: DocumentRow[]
}

export interface DocumentVersion {
  version: number
  system_id: string | null
  at: string | null
  sha256: string | null
  bytes: number | null
  device: Named | null
  uploaded_by: Named | null
}

export interface Note {
  note_id: string
  document_id: string
  kind: string | null
  text: string | null
  basis: string | null
  author: string | null
  created_at: string | null
  refs: string[] | null
}

export interface DocumentDetail {
  v: number
  document_id: string
  system_id: string | null
  system_name: string | null
  /** The caller may not read the system, so its name is not given. */
  system_name_hidden: boolean
  /** Another system the caller may read has the same name; `system_workspace` (an identifier, null: none) tells them apart. */
  system_namesake?: boolean
  system_workspace?: string | null
  versions: DocumentVersion[]
  notes: Note[]
}

export interface VersionDetail {
  v: number
  document_id: string
  version: DocumentVersion
  versions: number
  previous: { version: number; sha256: string | null; bytes: number | null } | null
  changed: boolean | null
  /** The applications upload the hash and the size of a document, not its text. */
  text: string | null
  notes: Note[]
}

// ---- clusters and cloud accounts ----
export interface RecordRow {
  host_id: string
  kind: 'cluster' | 'cloud_account'
  provider: string | null
  /** The name a person or an agent chose; never evidence of what the record is. */
  label: string | null
  identity: 'confirmed' | 'not_confirmed'
  about: {
    version: string | null
    distribution: string | null
    namespaces: string | null
    account: string | null
    partition: string | null
    alias: string | null
    eks: { account: string | null; cluster: string | null; region: string | null; service: string | null; record: { host_id: string; label: string | null } | null } | null
  }
  addresses: string[]
  fingerprints: Fingerprint[]
  authorities: string[]
  production: { record: Mark; confirmed: boolean }
  placements: Array<{ system_id: string; name: string | null; namesake?: boolean; workspace?: string | null; prefix: string | null; scope: RecordScope; mark: Mark; production: boolean }>
  /** How many more systems hold the record that the reader may not read. */
  hidden_placements: number
  first_seen_at: string | null
  last_seen_at: string | null
  last_seen_by: { user: Named | null; device: NamedDevice | null }
}

export interface RecordDetail extends RecordRow {
  v: number
  ways: AccessEntry[]
  hidden_ways: number
  /** The web panels reached through the record. */
  panels: AccessEntry[]
  hidden_panels: number
  related: Array<{ host_id: string; kind: 'cluster' | 'cloud_account'; label: string | null; last_seen_at: string | null; relation: 'same' | 'ambiguous' | 'possible' | 'other_uid_same_address'; evidence: string[] }>
  hidden_related: number
}

// ---- registry of systems ----
export interface RegistryHost extends TargetFields {
  host_id: string
  machine_name: string | null
  /** The name a person gave the machine, to show instead of `machine_name`; absent from an older server. */
  given_name?: string | null
  addresses: string[]
  fingerprints: Fingerprint[]
  last_seen_at: string | null
  /** The systems this host record is placed in that the reader may read, in the order they were added (this one included). */
  system_ids: string[]
  /** How many other systems hold the machine that the reader may not read; absent from an older server. */
  hidden_systems?: number
  /** Clones: records with the same SSH host key or RDP certificate under another machine name; absent from an older server. */
  duplicate_of?: DuplicateOf[]
}

/** Information, not a collision: another host record of the same machine is placed in another system. */
export interface RegistryShared {
  host_id: string
  other_system_id: string
  other_host_id: string
}

export interface RegistryRow {
  system_id: string
  name: string | null
  /** Another system the caller may read has the same name. */
  namesake?: boolean
  prefix: string | null
  /** The system groups (areas), in the system's order; `[]`: none. */
  areas: string[]
  /** The workspace the system is in (an identifier); null for none, absent from an older server. */
  workspace?: string | null
  /** The first upload about the system was an attach to a system made elsewhere, not its creation. */
  adopted: boolean
  /** The caller can open the knowledge page of this system: knowledge exists for it and the caller may read it. */
  knowledge?: boolean
  created: { by: string | null; user: Named | null; device: Named | null; at: string | null }
  first_seen_at: string | null
  last_seen_at: string | null
  hosts: RegistryHost[]
  /** Only a prefix used by another system (`hosts` is always empty since a machine may be in several systems). */
  collision: { hosts: RegistryShared[]; prefix: string[]; /** How many more systems with the prefix there are that the reader may not read. */ hidden?: number } | null
  /** The same machine in other systems ("also in"); absent from an older server. */
  shared?: RegistryShared[]
}

export interface DownloadRow {
  at: string | null
  user: Named | null
  device: Named | null
  system_id: string
  system_name: string | null
  /** Another system the caller may read has the same name; `system_workspace` (an identifier, null: none) tells them apart. */
  system_namesake?: boolean
  system_workspace?: string | null
}

// ---- synchronisation flags ----
export interface Flag {
  id: number
  kind: string
  device: Named | null
  user: Named | null
  stream: string | null
  number: number | null
  detail: Record<string, unknown> | null
  created_at: string
}

// ---- administration ----
export interface AdminUser {
  id: string
  email: string
  name: string
  roles: string[]
  banned: boolean
  /** What the administrator typed when banning; null when none was given (or the account is not banned). */
  banReason?: string | null
  banExpires?: string | null
  twoFactorEnabled: boolean
  createdAt: string
}

export interface AdminDevice {
  id: string
  name: string
  /** What the device reported at registration; null when it reported nothing. Untrusted labels. */
  host?: string | null
  account?: string | null
  userId: string | null
  userName: string | null
  userEmail: string | null
  firstSeenAt: string | null
  lastSeenAt: string | null
  revokedAt: string | null
  /** The administrator who revoked the device, or `system:user-deleted` when its user was deleted. */
  revokedBy?: string | null
  /** The name of that administrator; null when the account is gone or the device was revoked by the system. */
  revokedByName?: string | null
  /** The core that signed this device in by delegation (the newest redeemed one); null when it signed in only with a password and a code. `name` is null when that core's record is gone. */
  signedInThrough?: SignedInThrough | null
}

/** The core that signed a device in by delegation, and when the device redeemed that delegation. */
export interface SignedInThrough extends Named {
  redeemedAt?: string | null
}

/**
 * A delegated sign-in (GET /api/manager/delegations): the core `from` asked the server for a one-time code for the core `to`
 * of the same user. An event of the server, not a record of a core's audit log.
 */
export interface DelegationRow {
  id: string
  kind: string
  from: NamedDevice | null
  to: NamedDevice | null
  user: Named | null
  created_at: string
  /** When the target core exchanged the code; null while it has not (yet or at all). */
  redeemed_at: string | null
}

/** A key of the PartnerIT application, registered at an interactive sign-in of the user (GET /api/admin/users/<id>/window-keys). */
export interface WindowKey {
  id: string
  /** The first 12 characters of the public key. */
  fingerprint: string
  firstLoginAt: string
  /** The core the first sign-in went through, and its name (null when that core's record is gone). */
  firstLoginDevice: string
  firstLoginDeviceName: string | null
  lastUsedAt: string | null
  revokedAt: string | null
  /** The id of the account that revoked the key. */
  revokedBy: string | null
  /** The name of that account; null when the account is gone. */
  revokedByName?: string | null
}

export interface Invitation {
  url: string
  expiresAt: string
}

export interface TicketLifetime {
  seconds: number
  min: number
  max: number
}
