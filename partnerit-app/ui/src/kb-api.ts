// Typed wrappers of the commands of the registry of systems (src-tauri/src/registry.rs) and of the knowledge base
// (src-tauri/src/kb_view.rs). Their top comments are the contract; nothing here adds to it. Names and texts arrive
// with a detected secret already replaced by its marker `[REDACTED:<type>:<n>]`: the page never holds a secret.
import { invoke } from '@tauri-apps/api/core'

// ---- the registry: hosts, systems, what the organisation's server knows

/** A host of another workstation that the server takes for the same machine. */
export interface CandidateHost {
  host_id: string
  machine_name: string | null
  same_machine_name: boolean | null
  last_seen_at: string | null
  last_seen_by_user: string | null
  last_seen_by_device: string | null
}

/** A system of the organisation that holds a host with one of this host's fingerprints. */
export interface Candidate {
  system_id: string
  name: string | null
  prefix: string | null
  /** The system groups (areas), in the system's order. */
  areas: string[]
  /** Another system uses this prefix. (The same machine in another system is information, not a collision.) */
  collision: boolean
  /** This workstation has the system already. */
  local: boolean
  /** This host is in the system already (attaching again only repeats the import). Absent from an older build: false. */
  placed?: boolean
  hosts: CandidateHost[]
}

export type Lookup = { state: 'known'; systems: Candidate[] } | { state: 'unknown' } | { state: 'not_known_now'; reason: string }

/** Payload of `registry_host_observed`, and the answer of `registry_lookup_host`. */
export interface LookupView {
  host_id: string
  /** Absent for a host. */
  kind?: 'host' | 'cluster' | 'cloud_account'
  machine_name: string | null
  address: string | null
  /** False: an agent added the host and nobody has connected to it yet. Absent from an older core: connected. */
  connected?: boolean
  added_by_agent?: AddedByAgent | null
  added_by_person?: AddedByPerson | null
  given_name?: string | null
  system_ids?: string[]
  lookup: Lookup
}

/** Which agent added a record (`<cli>:<conversation id>`), when, and the reason it gave: the agent's text, shown as data. */
export interface AddedByAgent {
  agent: string
  at: string
  why: string
}

/** The person who added a host by its address, without a connection, and when. */
export interface AddedByPerson {
  user: string
  at: string
}

export interface HostRow {
  host_id: string
  short_id: string
  /** `cluster` or `cloud_account`; absent for a host. Such a row has no keys, no clones and no ways in (targets-api.ts). */
  kind?: 'host' | 'cluster' | 'cloud_account'
  machine_name: string | null
  /** The address seen last. */
  address: string | null
  addresses: string[]
  /** The ones of `addresses` that an agent's merge brought and the person has not decided about (waiting-addresses.ts); never
   *  `address`. Absent from an older core: none. */
  waiting_addresses?: string[]
  first_seen: string | null
  last_seen: string | null
  /** Every system of the host, in the order they were added; empty for none. */
  system_ids: string[]
  /** Other hosts that share an SSH host key or an RDP certificate with this one under a different machine name (clones); empty for none. */
  duplicate_of: DuplicateRow[]
  /**
   * The cores the host is reached from, the newest connection first (src-tauri registry `ReachRow`): the core's
   * instance, the computer and account it runs under, and its last connection to the host. Empty while none connected.
   */
  reachable_from?: ReachRow[]
  /** False while nobody has connected to the host (it was added by its address). Absent from an older core: connected. */
  connected?: boolean
  /** No key of the host is known: only then its address and machine name can be edited. Absent from an older core. */
  awaits_identity?: boolean
  added_by_agent?: AddedByAgent | null
  added_by_person?: AddedByPerson | null
  /** The name a person gave the host, to show instead of `machine_name`. Absent from an older core. */
  given_name?: string | null
  /** The workspaces the host is seen in: those of its systems, or its own. Absent from a core without workspaces. */
  workspaces?: string[]
  /** Its own workspace, which counts only while it has no system. */
  own_workspace?: string | null
}

export interface ReachRow {
  instance: string
  host: string
  account: string
  last_connected: string
}

export interface DuplicateRow {
  host_id: string
  machine_name: string | null
  /** The shared fingerprint kinds. */
  kinds: ('ssh-host-key' | 'rdp-certificate')[]
}

export interface SystemHead {
  id: string
  name: string
  prefix: string
  /** The system groups (areas), in the order the person gave them; `[]`: none. */
  areas: string[]
  created_at: string
  created_by: string
  added_by_agent?: AddedByAgent | null
  /** The system came from the server: another person created it, and `created_by` is who attached it here. Absent from a core
   *  that does not say (system-delete.ts). */
  adopted?: boolean
  /** The workspace the system is in, or null. Absent from a core without workspaces. */
  workspace?: string | null
  /** The system was deleted on the server and this is the core's own copy, which is not synchronised. `kept: false`: the
   *  person has not decided yet (`systemDelete` removes the copy, `systemKeepLocal` keeps it); `kept: true`: kept as a local
   *  one. Absent for every other system, and again when the server has the system back. Changes arrive with `kb_changed`. */
  deleted_on_server?: { deleted_at: string; kept: boolean }
}

export interface SystemRow extends SystemHead {
  /** Newest first. */
  hosts: HostRow[]
}

export interface DocumentWrite {
  path: string
  sha256: string
  changed: boolean
}

/** The answer of the three local placements (create, assign, unassign). `system` is the system the host entered or left. */
export interface Placement {
  system: SystemHead | null
  host: HostRow
  /** The regenerated documents; `error` says why they were not (the placement itself stands). */
  documents: { system: DocumentWrite | null; host: DocumentWrite | null; error: string | null }
}

export interface Rejected {
  id: string
  /** English, never the item's text. */
  reason: string
}

/** A secret found in an imported description: the rule, the type and the fact's key. Never a value. */
export interface SecretHit {
  rule: string
  kind: string
  key: string | null
}

export interface ImportReport {
  facts_added: number
  facts_known: number
  facts_older: number
  facts_rejected: Rejected[]
  notes_added: number
  notes_known: number
  notes_rejected: Rejected[]
  secrets: SecretHit[]
  truncated_values: number
}

/** What `registry_attach_host` did. */
export interface AttachReport {
  system: SystemHead
  /** The system was added to this workstation now (false: it was here already). */
  created: boolean
  /** Fields of the local system that differ from the server's and were kept. */
  differs: ('name' | 'prefix' | 'areas')[]
  matched_hosts: string[]
  unreadable_values: number
  import: ImportReport
  system_document: DocumentWrite
  host_document: DocumentWrite
}

// ---- the knowledge base

export type TargetKind = 'system' | 'host'

export interface Target {
  kind: TargetKind
  id: string
}

export interface DocInfo {
  path: string
  sha256: string
  generated_at: string
}

export interface SwitchSummary {
  collection_disabled: boolean
  disabled_count: number
}

export interface HostEntry {
  host_id: string
  short_id: string
  machine_name: string | null
  given_name?: string | null
  address: string | null
  /** Every system of the host in placement order, the same in every entry of the host. */
  system_ids: string[]
  /** The host's facts (the same under each of its systems). */
  facts: number
  /** Its notes in the system this entry is listed under (among the hosts without a system: its unplaced notes). */
  notes: number
  /** The newest complete collector run. */
  last_collected: string | null
  document: DocInfo | null
  /** The effective switches: the host's own and those of every system it is in, together. */
  switches: SwitchSummary
}

export interface SystemEntry {
  id: string
  name: string
  prefix: string
  areas: string[]
  notes: number
  document: DocInfo | null
  switches: SwitchSummary
  hosts: HostEntry[]
}

/** Only what has a description: at least one current fact or one note. */
export interface Overview {
  systems: SystemEntry[]
  unassigned_hosts: HostEntry[]
}

export interface DocumentView {
  kind: TargetKind
  id: string
  document_id: string
  name: string
  exists: boolean
  /** Markdown generated by the application; null when the file was never written. */
  text: string | null
  /** How many detected secrets were replaced by their marker in `text`. */
  redacted: number
  /** Where the file is or will be. */
  path: string
  sha256: string | null
  generated_at: string | null
  bytes: number
}

export interface NoteOrigin {
  from: string
  device: string | null
  remote_host: string | null
  imported_at: string
}

export interface Note {
  id: string
  kind: 'observation' | 'conclusion'
  text: string
  /** For an observation how it was seen, for a conclusion what it rests on. */
  basis: string
  /** `user:<account>` or `<cli>:<conversation>`. */
  author: string
  created_at: string
  /** Written by the person who is signed in: only these are changed and deleted (`noteEdit`, `noteDelete`). */
  own: boolean
  /** The version shown; `noteEdit` and `noteDelete` send it back, and are refused when a newer one is stored. */
  revision: number
  /** When the person changed it last; null for a note as it was written. */
  edited_at: string | null
  refs: string[]
  /** Set for a note imported from the server. */
  origin: NoteOrigin | null
  /** The system the note belongs to; null for a note written while the host had no system. */
  system_id: string | null
  redacted: number
}

/** What the person writes in a note. In an edit an absent field stays as it is. */
export interface NoteFields {
  text?: string
  /** Absent in a new note: an observation. */
  noteKind?: Note['kind']
  /** How it was seen, or what it rests on; may be absent. */
  basis?: string
  /** Fact keys the note refers to, at most 20. */
  refs?: string[]
}

export interface NotesView {
  document_id: string
  /** Oldest first. */
  notes: Note[]
}

export interface CollectorInfo {
  /** `<platform>.<topic>`. */
  id: string
  platform: string
  /** One English sentence of the application; the page translates the ones it knows. */
  purpose: string
  /** Needs root (Linux, FreeBSD) or an elevated administrator (Windows). */
  privileged: boolean
}

export interface Switches {
  /** Switched-off collector ids. */
  disabled: string[]
  collection_disabled: boolean
}

/** What one system of a host has switched off. */
export interface SystemSwitches extends Switches {
  id: string
  name: string
}

export interface SettingsView {
  kind: TargetKind
  id: string
  name: string
  /** The targets whose switches make `effective`: a system itself; a host, then each of its systems in placement order. */
  applies_to: Target[]
  /** Always true since a host's own switches keep applying in its systems (kept for older pages). */
  editable: boolean
  /** The target's own switches: the ones the form edits. */
  switches: Switches
  /** The ones a collection uses: the host's own and those of every system it is in, together. */
  effective: Switches
  /** For a host, what each of its systems has set, in placement order; `[]` for a system. */
  by_system: SystemSwitches[]
  collectors: CollectorInfo[]
}

/** Where an imported fact comes from (crates/services kb_view.rs `OriginView`). */
export interface FactOrigin {
  from: string
  device: string | null
  remote_host: string | null
  imported_at: string
}

/** A fact value: a boolean, an integer, a string or a list of strings; secrets are replaced by their markers. */
export type FactValue = boolean | number | string | string[]

/** A fact a collector read: source `collector`, date `collected_at`, basis `command`. */
export interface CollectedFact {
  id: string
  key: string
  value: FactValue
  collector: string
  command: string
  collected_at: string
  confidence: 'read' | 'to_confirm'
  origin: FactOrigin | null
  redacted: number
}

/**
 * A fact an agent recorded: source `protocol` (the channel), `session` and `author`, date `recorded_at`, basis `basis`.
 * `conflict`: a collector's current fact of the same key has another value (the collected one wins for display);
 * `collected_fact_id` names that collected fact, also when the values agree.
 */
export interface AgentFact {
  id: string
  key: string
  subject: string
  value: FactValue
  basis: string
  protocol: string
  session: string | null
  author: string
  recorded_at: string
  system_id: string | null
  origin: FactOrigin | null
  conflict: boolean
  collected_fact_id: string | null
  redacted: number
}

/** The last run of a collector on a host; `complete: false`: its output was cut or not understood, and it marks nothing gone. */
export interface CollectorRun {
  collector: string
  command: string
  collected_at: string
  complete: boolean
  redacted: number
}

export interface HostFacts {
  host_id: string
  short_id: string
  machine_name: string | null
  given_name?: string | null
  collected: CollectedFact[]
  agent: AgentFact[]
  /** By collector, also those that found nothing. Absent from an older core. */
  runs?: CollectorRun[]
}

/** The command `kb_facts {kind, id}`: one host's, or every host of a system's, facts as data. */
export interface FactsView {
  kind: TargetKind
  id: string
  name: string
  hosts: HostFacts[]
}

/** Payload of `kb_changed`: no text, the page asks again for what it shows. */
export interface KbChanged {
  revision: number
  kb_seq: number
  documents: string[]
  notes: string[]
  facts: boolean
  settings: boolean
}

/** What `registry_system_delete` did: the hosts it took out of the system first (each now in its other systems, or
 *  among the hosts without a system), and whether the system had a knowledge base and an issue database to remove. */
export interface SystemDeleted {
  system: string
  unassignedHosts: string[]
  removed: { knowledge: boolean; issues: boolean }
}

// ---- what a person adds, edits and deletes by hand (crates/services/src/registry_person.rs, job-7qhx.27)

/** `registry_system_add`. `similar`: nothing was created; the same call with `another` goes on. */
export type SystemAdded = { state: 'added'; system: SystemHead; document_error: string | null } | { state: 'similar'; systems: SystemHead[] }

/** Hosts that may be the one the person writes down; nothing was saved. `reason` is `address` (exactly this address) or
 *  `similar` (the same host at another port, or the same machine name). With `can_go_on` the same call with `another` saves
 *  it; without it a machine name that differs from theirs is needed first. */
export interface HostSimilar {
  state: 'similar'
  reason: 'address' | 'similar'
  hosts: HostRow[]
  can_go_on: boolean
}
export type HostAdded = { state: 'added'; host: HostRow; document_error: string | null } | HostSimilar
export type HostUpdated = { state: 'changed'; host: HostRow; document_error: string | null } | HostSimilar

export interface NewHost {
  address: string
  port: number
  /** The name the machine is expected to report; its first connection compares it. */
  machineName?: string | null
  /** The name to show. */
  name?: string | null
  systemId?: string | null
  another?: boolean
}

/** An absent field stays as it is; `''` takes the value away. `systemIds` is the whole list. `address` goes with `port`. */
export interface HostChange {
  hostId: string
  name?: string
  machineName?: string
  address?: string
  port?: number
  systemIds?: string[]
  another?: boolean
}

export interface SystemChange {
  system: string
  name?: string
  prefix?: string
  /** The whole new list of system groups (trimmed, repeats dropped, at most 16); `[]`: in no group; absent: unchanged. */
  areas?: string[]
}

/** Whether the prefix can change: `issues` (the system has an issue database, whose issues carry `issues_prefix`) or
 *  `unknown` (the issue databases are not available in the core now) say why not. */
export interface SystemUpdated {
  system: SystemHead
  document_error: string | null
  issues_renamed?: number
}
export interface SystemEditInfo {
  system: SystemHead
  prefix_editable: boolean
  /** `unknown`: the issue databases cannot be read now, so nobody can tell. */
  prefix_reason: 'unknown' | null
  /** The prefix of the issues now. */
  issues_prefix: string | null
  /** The system has issues: they get the new prefix, and their old identifiers still lead to them. */
  issues_follow?: boolean
}

/** What the deletion of a host would remove, and what stops it (`sessions`). */
export interface HostDeleteInfo {
  host: HostRow
  /** The name to type. */
  confirm_name: string
  systems: SystemHead[]
  notes: number
  facts: number
  ways_in: number
  /** The issues tied to the host: they stay and lose the tie. Null: an issue database could not be read. */
  issues: number | null
  /** The open sessions of this core to the host; while there are any the deletion is refused. */
  sessions: { kind: 'ssh' | 'rdp' | 'vnc' | 'web' | 'tunnel' | 'console'; name: string }[]
}

export interface HostDeleted {
  host: string
  short_id: string
  systems: string[]
  removed: { facts: number; notes: number }
  issues_untied: number
  issues_failed: number
  /** English: what could not be removed after the record was. The deletion stands. */
  problems: string[]
}

export const OBSERVED_EVENT = 'registry_host_observed'
/** An agent created a system; the payload is its `SystemHead`. */
export const SYSTEM_ADDED_EVENT = 'registry_system_added'
export const KB_CHANGED_EVENT = 'kb_changed'

export const kbApi = {
  lookupHost: (hostId: string) => invoke<LookupView>('registry_lookup_host', { hostId }),
  attachHost: (hostId: string, systemId: string) => invoke<AttachReport>('registry_attach_host', { hostId, systemId }),
  systemsList: () => invoke<SystemRow[]>('registry_systems_list'),
  hostsUnassigned: () => invoke<HostRow[]>('registry_hosts_unassigned'),
  /** The latest hosts a connect recorded in this login (oldest first), what `registry_host_observed` said: read after a gap. */
  hostsObserved: () => invoke<LookupView[]>('registry_hosts_observed'),
  /** The latest systems agents created in this login, read after a gap as the hosts are. */
  systemsObserved: () => invoke<SystemHead[]>('registry_systems_observed'),
  /** `areas`: the system groups (`[]`: none). Errors: `registry_invalid` (`data.field`: `area identifier` for one wrong
   *  group, `areas` for more than 16). */
  systemCreate: (hostId: string, name: string, prefix: string, areas: string[]) =>
    invoke<Placement>('registry_system_create', { hostId, name, prefix, areas }),
  hostAssign: (hostId: string, systemId: string) => invoke<Placement>('registry_host_assign', { hostId, systemId }),
  hostUnassign: (hostId: string, systemId: string) => invoke<Placement>('registry_host_unassign', { hostId, systemId }),
  /** Deletes a system for good (job-8nok): its hosts leave it first, then its knowledge base and its issue database go,
   *  here and on the server. `confirmName` is the name the person typed; the core refuses one that differs
   *  (`system_name_mismatch`), a system it does not know (`system_not_found`), and the delete while an issue command of
   *  the core runs on the system's issue database (`system_busy`; nothing was deleted). */
  systemDelete: (system: string, confirmName: string) => invoke<SystemDeleted>('registry_system_delete', { system, confirmName }),
  /** Keeps the copy of a system that was deleted on the server as a local one. Errors: `system_not_found`,
   *  `system_not_deleted_on_server` (no such mark, or the server has the system again). */
  systemKeepLocal: (system: string) => invoke<SystemHead>('registry_system_keep_local', { system }),
  /** `areas`: the system groups (`[]`: none). Errors: `registry_invalid` (`data.field`: `area identifier` for one wrong
   *  group, `areas` for more than 16), `registry_prefix_taken`, `registry_prefix_reserved`. */
  systemAdd: (name: string, prefix: string, areas: string[], another = false) => invoke<SystemAdded>('registry_system_add', { name, prefix, areas, another }),
  systemEditInfo: (system: string) => invoke<SystemEditInfo>('registry_system_edit_info', { system }),
  /** Errors: `system_not_found`, `registry_invalid`, `registry_prefix_taken`, `registry_prefix_reserved`, `system_prefix_fixed` (`data.reason`:
   *  `unknown`), `system_prefix_rename_failed` (nothing changed). `issues_renamed`: how many issues got a new identifier. */
  systemUpdate: (change: SystemChange) => invoke<SystemUpdated>('registry_system_update', { ...change }),
  /** Errors: `registry_invalid` (`data.field`), `registry_unknown_system`. */
  hostAdd: (host: NewHost) => invoke<HostAdded>('registry_host_add', { ...host }),
  /** Errors: `registry_unknown_host`, `registry_unknown_system`, `registry_invalid`, `registry_host_identified` (`data.field`), `registry_not_a_host`. */
  hostUpdate: (change: HostChange) => invoke<HostUpdated>('registry_host_update', { ...change }),
  hostDeleteInfo: (hostId: string) => invoke<HostDeleteInfo>('registry_host_delete_info', { hostId }),
  /** Deletes a host for good. Errors, with nothing deleted: `host_name_mismatch`, `host_session_open` (`data.sessions`),
   *  `registry_unknown_host`, `registry_not_a_host`, `registry_error`. */
  hostDelete: (hostId: string, confirmName: string) => invoke<HostDeleted>('registry_host_delete', { hostId, confirmName }),
  overview: () => invoke<Overview>('kb_overview'),
  document: (target: Target) => invoke<DocumentView>('kb_document', { kind: target.kind, id: target.id }),
  /** The facts as data: those collectors read and those agents recorded, with the conflict mark (`kb_facts`). */
  facts: (target: Target) => invoke<FactsView>('kb_facts', { kind: target.kind, id: target.id }),
  /** For a host: the notes of its current systems and its unplaced ones, or with `system` only those in that system. */
  notes: (target: Target, system?: string) => invoke<NotesView>('kb_notes', { kind: target.kind, id: target.id, ...(system ? { system } : {}) }),
  /** Adds a note of the person. A note of a host that is in several systems names one of them (`system`). Errors:
   *  `kb_note_secret` (`data.rule`), `kb_note_system_required` (`data.systems`), `kb_note_not_in_system`, `kb_unknown_system`,
   *  `kb_unknown_host`, `kb_invalid` (`data.detail`: empty, or larger than one synchronisation item holds, 200 000 bytes with its basis). */
  noteAdd: (target: Target, fields: NoteFields, system?: string | null) => invoke<Note>('kb_note_add', { kind: target.kind, id: target.id, ...(system ? { system } : {}), ...fields }),
  /** Changes a note of the person. Errors: `kb_note_changed` (`data.revision`: a newer version is stored), `kb_note_unknown`
   *  (deleted meanwhile), `kb_note_not_yours`, `kb_note_secret`, `kb_invalid`. */
  noteEdit: (noteId: string, revision: number, fields: NoteFields) => invoke<Note>('kb_note_edit', { noteId, revision, ...fields }),
  /** Deletes a note of the person, on every device. Errors: `kb_note_changed`, `kb_note_unknown`, `kb_note_not_yours`. */
  noteDelete: (noteId: string, revision: number) => invoke<{ note_id: string; document_id: string }>('kb_note_delete', { noteId, revision }),
  settingsGet: (target: Target) => invoke<SettingsView>('kb_settings_get', { kind: target.kind, id: target.id }),
  settingsSet: (target: Target, disabled: string[], collectionDisabled: boolean) =>
    invoke<SettingsView>('kb_settings_set', { kind: target.kind, id: target.id, disabled, collectionDisabled }),
}
