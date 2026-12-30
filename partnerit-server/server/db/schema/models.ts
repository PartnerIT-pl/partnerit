// Read models of the manager's views. They are folded from `sync_item` by server/lib/models (at intake, in the same
// transaction as the items, and by the rebuild that replays every stored item in the order of `sync_item.id`). Nothing
// here is a source of truth: any table of this file can be emptied and rebuilt. No foreign keys, like the intake tables.
// Strings that come from a payload are cut to a bounded length before they are stored (see server/lib/models/util.ts).
import { sql } from 'drizzle-orm'
import { bigint, boolean, index, integer, jsonb, pgTable, primaryKey, text, timestamp } from 'drizzle-orm/pg-core'

/** Which version of the folding rules built the models; `ensureModels` rebuilds when it differs (see server/lib/models/rebuild.ts). */
export const readModelState = pgTable('read_model_state', {
  name: text('name').primaryKey(),
  version: integer('version').notNull(),
  rebuiltAt: timestamp('rebuilt_at').notNull().defaultNow(),
})

/** One incident of one device with its latest state. The history of states is read from `sync_item`. */
export const incident = pgTable(
  'incident',
  {
    deviceId: text('device_id').notNull(),
    incidentId: text('incident_id').notNull(),
    /** The user of the access token that uploaded it. */
    userId: text('user_id').notNull(),
    /** Number of the `incident` item (0 while only a decision of it is known). */
    number: bigint('number', { mode: 'number' }).notNull().default(0),
    receivedAt: timestamp('received_at').notNull(),
    detectedAt: timestamp('detected_at'),
    route: text('route'),
    rule: text('rule'),
    secretType: text('secret_type'),
    /** The application's own user, conversation, system, host and session of the occurrence. */
    whoUser: text('who_user'),
    conversation: text('conversation'),
    systemRef: text('system_ref'),
    hostRef: text('host_ref'),
    sessionRef: text('session_ref'),
    originKind: text('origin_kind'),
    tool: text('tool'),
    occurrences: integer('occurrences').notNull().default(1),
    reachModel: text('reach_model'),
    reachHost: text('reach_host'),
    reachDisk: text('reach_disk'),
    /** The application's offline check of the secret's format: `valid`, `invalid`, `expired` or `unknown`; null from versions without it. */
    format: text('format'),
    /**
     * What the person in the window sees around the incident, as the application sent it and as `incidentContext`
     * (models/incidents.ts) validated it: `{agent_tool?, command?, subject?, excerpt?, excerpt_missing?, sent_with_consent?}`. The excerpt holds the
     * secret's marker, never the secret. Null from versions without it.
     */
    context: jsonb('context'),
    /** `open`, `confirmed` or `dismissed`. */
    state: text('state').notNull().default('open'),
    decidedBy: text('decided_by'),
    decidedAt: timestamp('decided_at'),
    /** Number of the item that set `state` (a later number wins). */
    stateNumber: bigint('state_number', { mode: 'number' }).notNull().default(0),
    /** The intake refused the incident item (secret check); every other column except the identity is empty. */
    rejectedRule: text('rejected_rule'),
  },
  (t) => [
    primaryKey({ columns: [t.deviceId, t.incidentId] }),
    index('incident_detected_idx').on(t.detectedAt),
    index('incident_state_idx').on(t.state),
    index('incident_rule_idx').on(t.rule),
    index('incident_route_idx').on(t.route),
    index('incident_who_idx').on(t.whoUser),
    index('incident_system_idx').on(t.systemRef),
    index('incident_user_idx').on(t.userId),
  ],
)

/** One audit record (or the stub of a refused one) with the fields a manager filters by. The full record is in `sync_item`. */
export const auditRecord = pgTable(
  'audit_record',
  {
    deviceId: text('device_id').notNull(),
    /** The number of the item in the device's `audit` stream. */
    number: bigint('number', { mode: 'number' }).notNull(),
    userId: text('user_id').notNull(),
    receivedAt: timestamp('received_at').notNull(),
    seq: bigint('seq', { mode: 'number' }),
    ts: timestamp('ts'),
    kind: text('kind'),
    whoUser: text('who_user'),
    conversation: text('conversation'),
    systemRef: text('system_ref'),
    hostRef: text('host_ref'),
    sessionRef: text('session_ref'),
    tool: text('tool'),
    /** `ok`, `error`, `refused`, `pending` (tool_call_finished; a hold or a waiting state since job-mltw) or `approved`, `cancelled`, `timed_out` (approvals). */
    outcome: text('outcome'),
    hash: text('hash'),
    /** The reason of the application's own stub (`oversized`, `secret`). */
    withheld: text('withheld'),
    rejectedRule: text('rejected_rule'),
    /** `{instance, host, account}` of the core that wrote the record (`data.context.core`), or null. */
    core: jsonb('core'),
    /** The server the record is about (`data.context.server`: `host` or `host:port`), or null. Added 2026-12-16. */
    serverRef: text('server_ref'),
  },
  (t) => [
    primaryKey({ columns: [t.deviceId, t.number] }),
    index('audit_ts_idx').on(t.ts),
    index('audit_kind_idx').on(t.kind),
    index('audit_who_idx').on(t.whoUser),
    index('audit_conversation_idx').on(t.conversation),
    index('audit_system_idx').on(t.systemRef),
    index('audit_host_idx').on(t.hostRef),
    index('audit_server_idx').on(t.serverRef),
    index('audit_session_idx').on(t.sessionRef),
    index('audit_outcome_idx').on(t.outcome),
    index('audit_user_idx').on(t.userId),
  ],
)

/** One Beads database of one device and where its journal stands. */
export const beadsDatabase = pgTable(
  'beads_database',
  {
    deviceId: text('device_id').notNull(),
    /** `system:<uuid>`, `area:<id>` or `general`. */
    databaseId: text('database_id').notNull(),
    userId: text('user_id').notNull(),
    systemId: text('system_id'),
    scope: text('scope'),
    prefix: text('prefix'),
    projectId: text('project_id'),
    /** The journal position the copy is at; events at or below it are ignored. */
    lastSeq: bigint('last_seq', { mode: 'number' }),
    lastExportId: text('last_export_id'),
    updatedAt: timestamp('updated_at').notNull(),
  },
  (t) => [primaryKey({ columns: [t.deviceId, t.databaseId] }), index('beads_database_system_idx').on(t.systemId)],
)

/** One issue of one database of one device, folded from events and full exports. */
export const beadsIssue = pgTable(
  'beads_issue',
  {
    deviceId: text('device_id').notNull(),
    databaseId: text('database_id').notNull(),
    issueId: text('issue_id').notNull(),
    userId: text('user_id').notNull(),
    /** The system the database belongs to; empty for an area database and the general one. */
    systemId: text('system_id'),
    prefix: text('prefix'),
    title: text('title'),
    status: text('status'),
    priority: integer('priority'),
    issueType: text('issue_type'),
    assignee: text('assignee'),
    labels: jsonb('labels').notNull().default([]),
    createdBy: text('created_by'),
    createdAt: timestamp('created_at'),
    updatedAt: timestamp('updated_at'),
    closedAt: timestamp('closed_at'),
    deleted: boolean('deleted').notNull().default(false),
    lastSeq: bigint('last_seq', { mode: 'number' }),
  },
  (t) => [
    primaryKey({ columns: [t.deviceId, t.databaseId, t.issueId] }),
    index('beads_issue_system_idx').on(t.systemId),
    index('beads_issue_status_idx').on(t.status),
    index('beads_issue_priority_idx').on(t.priority),
    index('beads_issue_assignee_idx').on(t.assignee),
    index('beads_issue_updated_idx').on(t.updatedAt),
    index('beads_issue_user_idx').on(t.userId),
  ],
)

/** A system id seen in the knowledge-base stream, and who uploaded about it (for the operator's own view). */
export const kbSystem = pgTable('kb_system', {
  systemId: text('system_id').primaryKey(),
  firstSeenAt: timestamp('first_seen_at').notNull(),
  lastSeenAt: timestamp('last_seen_at').notNull(),
})

export const kbSystemUser = pgTable('kb_system_user', { systemId: text('system_id').notNull(), userId: text('user_id').notNull() }, (t) => [
  primaryKey({ columns: [t.systemId, t.userId] }),
])

/**
 * The first user to report a record: the user of the earliest stored item (the smallest `sync_item.id`) of the `kb` or
 * `registry` stream that names a system (`kind` `system`) or a host record (`host`). The smallest id wins whichever item is
 * folded first, so a rebuild gives the same row. An item names a record by its fields only; naming one does not give the
 * sender a right to read it (the reading rules are in server/lib/manager/common.ts): the first reporter has it. A host is
 * placed in a system, or taken out, and its record is written, only by the user who reported it first (`upsertPlacements`,
 * `applyRegistry`). `core` is a core by the `instance` of its `host_reached` items: only its first reporter speaks for it.
 */
export const recordOwner = pgTable(
  'record_owner',
  { kind: text('kind').notNull(), recordId: text('record_id').notNull(), userId: text('user_id').notNull(), item: bigint('item', { mode: 'number' }).notNull() },
  (t) => [primaryKey({ columns: [t.kind, t.recordId] })],
)

/** A host seen in the knowledge-base stream and when. Where it is placed is in `registry_placement` (a host may be in several systems). */
export const kbHost = pgTable('kb_host', {
  hostId: text('host_id').primaryKey(),
  firstSeenAt: timestamp('first_seen_at').notNull(),
  lastSeenAt: timestamp('last_seen_at').notNull(),
})

/** Every version of every fact. The current value of a key is its latest version that is not gone. */
export const kbFact = pgTable(
  'kb_fact',
  {
    factId: text('fact_id').primaryKey(),
    itemId: bigint('item_id', { mode: 'number' }).notNull(),
    deviceId: text('device_id').notNull(),
    userId: text('user_id').notNull(),
    systemId: text('system_id').notNull(),
    hostId: text('host_id').notNull(),
    key: text('key').notNull(),
    /** `{"v": <the value>}`: a bare JSON string would be parsed a second time when drizzle reads it back. */
    value: jsonb('value'),
    collector: text('collector'),
    command: text('command'),
    collectedAt: timestamp('collected_at').notNull(),
    confidence: text('confidence'),
    supersedes: text('supersedes'),
    goneAt: timestamp('gone_at'),
  },
  (t) => [index('kb_fact_host_key_idx').on(t.hostId, t.key), index('kb_fact_system_idx').on(t.systemId), index('kb_fact_user_idx').on(t.userId)],
)

/**
 * The facts agents and the person recorded (`kb_fact` of the application, change kind `agent_fact_added`), one row per host,
 * system, key, `person` (the person's fact of a key and an agent's fact of the same key are both kept) and user: what one user
 * states is never replaced by another user's statement of the same key, whatever the payload says. `system_id` is the placement
 * the fact holds in, or the nil UUID for a fact of the host in every system. Of one user's rows of a slot the row of
 * the latest (`recorded_at`, `item_id`) wins, so it does not depend on the order in which devices' batches arrive. Kept
 * apart from `kb_fact`: a collector's fact of the same key wins for display and a difference is a conflict (read side).
 * A row with `retracted` is a statement like the others, that an agent of the user took the fact back: it has no value, takes the
 * place of the user's older row and is never shown (`stands` in server/lib/stated-by.ts), but the download carries it to the other cores.
 */
export const kbAgentFact = pgTable(
  'kb_agent_fact',
  {
    hostId: text('host_id').notNull(),
    systemId: text('system_id').notNull(),
    key: text('key').notNull(),
    factId: text('fact_id').notNull(),
    itemId: bigint('item_id', { mode: 'number' }).notNull(),
    deviceId: text('device_id').notNull(),
    userId: text('user_id').notNull(),
    /** What the fact is about: `os`, `service`, `port`, ... */
    subject: text('subject'),
    /** `{"v": <the value>}`, as in `kb_fact`. */
    value: jsonb('value'),
    basis: text('basis').notNull(),
    /** The channel it was learned over (`ssh`, `rdp`, `web`, ...; open to new names). */
    channel: text('channel').notNull(),
    session: text('session'),
    /** `<cli>:<conversation>`. */
    author: text('author').notNull(),
    /** The person's own fact (author `user:<label>`): it has its own slot, so an agent's fact of the same key does not replace it. */
    person: boolean('person').notNull().default(false),
    /** An agent took the fact back (`kb_retract`): `value` is `{"v": null}`, `basis` and `author` are why and who. */
    retracted: boolean('retracted').notNull().default(false),
    recordedAt: timestamp('recorded_at').notNull(),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.systemId, t.key, t.person, t.userId] }), index('kb_agent_fact_system_idx').on(t.systemId), index('kb_agent_fact_user_idx').on(t.userId)],
)

/**
 * The time a fact was reported gone, kept apart from `kb_fact` so that it does not depend on which arrives first, the
 * fact or its `fact_gone` (two devices upload in any order). The earliest report of each user wins; `kb_fact.gone_at` is copied
 * from the report of the user whose fact it is.
 */
export const kbFactGone = pgTable(
  'kb_fact_gone',
  {
    factId: text('fact_id').notNull(),
    userId: text('user_id').notNull(),
    goneAt: timestamp('gone_at').notNull(),
  },
  (t) => [primaryKey({ columns: [t.factId, t.userId] })],
)

/**
 * The ways into hosts that a user deleted completely (`access_entry_deleted`, server/lib/models/access-deletions.ts): what the
 * user's devices state about the entry with a time up to `deleted_at` does not count and is not kept.
 */
export const kbAccessDeleted = pgTable(
  'kb_access_deleted',
  {
    userId: text('user_id').notNull(),
    hostId: text('host_id').notNull(),
    protocol: text('protocol').notNull(),
    /** The id in `access.<protocol>[<id>]`. */
    entry: text('entry').notNull(),
    deletedAt: timestamp('deleted_at').notNull(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.hostId, t.protocol, t.entry] }), index('kb_access_deleted_host_idx').on(t.hostId)],
)

/**
 * Notes. The key is the note and the account that uploaded it: the identifier alone names no note, because everybody can compute the one
 * that a merge of two host records gives a note (crates/kb/src/notes.rs) and take it first. A reader tells two of them apart by the account.
 */
export const kbNote = pgTable(
  'kb_note',
  {
    noteId: text('note_id').notNull(),
    itemId: bigint('item_id', { mode: 'number' }).notNull(),
    deviceId: text('device_id').notNull(),
    userId: text('user_id').notNull(),
    systemId: text('system_id').notNull(),
    documentId: text('document_id').notNull(),
    kind: text('kind'),
    text: text('text'),
    basis: text('basis'),
    author: text('author'),
    createdAt: timestamp('created_at').notNull(),
    refs: jsonb('refs').notNull().default([]),
    /** How many times the person changed the note; 0 for a note as it was written. */
    revision: integer('revision').notNull().default(0),
    editedAt: timestamp('edited_at'),
    /** The person deleted the note: the row stays without its text, so that the other devices hear of it; no page shows it. */
    deletedAt: timestamp('deleted_at'),
  },
  (t) => [primaryKey({ columns: [t.noteId, t.userId] }), index('kb_note_document_idx').on(t.documentId), index('kb_note_system_idx').on(t.systemId)],
)

/** A regeneration of a document: its hash and size. The application does not upload the text of a document. */
export const kbDocumentVersion = pgTable(
  'kb_document_version',
  {
    deviceId: text('device_id').notNull(),
    number: bigint('number', { mode: 'number' }).notNull(),
    itemId: bigint('item_id', { mode: 'number' }).notNull(),
    userId: text('user_id').notNull(),
    systemId: text('system_id').notNull(),
    documentId: text('document_id').notNull(),
    at: timestamp('at').notNull(),
    sha256: text('sha256'),
    bytes: bigint('bytes', { mode: 'number' }),
  },
  (t) => [primaryKey({ columns: [t.deviceId, t.number] }), index('kb_document_version_doc_idx').on(t.documentId, t.at), index('kb_document_version_system_idx').on(t.systemId)],
)

// ---- registry of systems and hosts (the `registry` stream, crates/feed/src/registry.rs) ----
// Shared between devices, so every column is chosen by an order-independent rule (see server/lib/models/registry.ts).

/**
 * A system of the organisation. The creation is the earliest (rank, time, item) of its `system_created` (rank 0) and
 * `system_adopted` (rank 1) items, and gives prefix, areas and the creator; rank 9 marks a system known only from an
 * assignment. The name is the latest (rank, time, item) of creations and renames (rank 2) and adoptions (rank 1).
 */
export const registrySystem = pgTable(
  'registry_system',
  {
    systemId: text('system_id').primaryKey(),
    name: text('name'),
    nameRank: integer('name_rank').notNull(),
    nameAt: timestamp('name_at').notNull(),
    nameItem: bigint('name_item', { mode: 'number' }).notNull(),
    prefix: text('prefix'),
    /** The system groups (areas), in the system's order; `{}`: none. Migration 0021 turned the single `area` into this list. */
    areas: text('areas').array().notNull().default(sql`'{}'::text[]`),
    /** `created_by` of the application (its local user label) and the user and device that uploaded the creation. */
    createdBy: text('created_by'),
    createdUserId: text('created_user_id'),
    createdDeviceId: text('created_device_id'),
    adopted: boolean('adopted').notNull().default(false),
    createdRank: integer('created_rank').notNull(),
    createdAt: timestamp('created_at').notNull(),
    createdItem: bigint('created_item', { mode: 'number' }).notNull(),
    /** The latest `system_prefix_set` / `system_area_set` (time, item): its value stands over the creation's. Null: none. */
    prefixAt: timestamp('prefix_at'),
    prefixItem: bigint('prefix_item', { mode: 'number' }),
    areaAt: timestamp('area_at'),
    areaItem: bigint('area_item', { mode: 'number' }),
    /**
     * The workspace the person put the system in (the latest `system_workspace_set`: its time and item), as it was written: the
     * workspace may have been deleted since, and the tree resolves that at reading (server/lib/workspaces.ts). Null with an item:
     * the person took it out of every workspace; null without an item: nobody has set it.
     */
    workspaceId: text('workspace_id'),
    workspaceAt: timestamp('workspace_at'),
    workspaceItem: bigint('workspace_item', { mode: 'number' }),
    firstSeenAt: timestamp('first_seen_at').notNull(),
    lastSeenAt: timestamp('last_seen_at').notNull(),
  },
  (t) => [index('registry_system_prefix_idx').on(t.prefix), index('registry_system_workspace_idx').on(t.workspaceId)],
)

/**
 * A deletion of a system (`kind` `system`) or of a host record (`host`) that was accepted for everybody: its sender created
 * the record or was a manager or an administrator when the deletion was folded. It is final: a later change of that person's
 * role, or the removal of the account, does not turn the deletion into a stranger's. Unlike the model tables it is not folded
 * from the stream again by a rebuild, because the role at the time of the rebuild is not the role at the time of the
 * deletion; the migration that created it marked the deletions of the versions that let anybody delete for everybody.
 */
export const deletionAccepted = pgTable('deletion_accepted', { kind: text('kind').notNull(), recordId: text('record_id').notNull() }, (t) => [primaryKey({ columns: [t.kind, t.recordId] })])

/**
 * The tombstone of a deleted system (`system_deleted` item of the registry stream): the identifier, who deleted it and
 * when. Folded from the stream like every model table: the earliest (time, item) wins, so the rows do not depend on the
 * order of arrival. While a row exists, every row any model holds of the system is removed after each fold and the
 * stored items about it are emptied (server/lib/models/registry.ts, `purgeSystems`); the identifier is a UUID, so a new
 * system that takes the prefix of a deleted one is another system and is not affected.
 */
export const registrySystemDeleted = pgTable('registry_system_deleted', {
  systemId: text('system_id').primaryKey(),
  deletedAt: timestamp('deleted_at').notNull(),
  deletedItem: bigint('deleted_item', { mode: 'number' }).notNull(),
  deletedUserId: text('deleted_user_id'),
  deletedDeviceId: text('deleted_device_id'),
})

/**
 * The tombstone of a deleted host record (`host_deleted` item), as `registrySystemDeleted`: while a row exists nothing
 * any model holds of the record stays (server/lib/models/registry.ts, `purgeHosts`). It is about one station's record:
 * another station's record of the same machine has another identifier and stays.
 */
export const registryHostDeleted = pgTable('registry_host_deleted', {
  hostId: text('host_id').primaryKey(),
  deletedAt: timestamp('deleted_at').notNull(),
  deletedItem: bigint('deleted_item', { mode: 'number' }).notNull(),
  deletedUserId: text('deleted_user_id'),
  deletedDeviceId: text('deleted_device_id'),
  /** The stored items about the record were emptied for everybody: a deletion by its creator, a manager or an administrator (server/lib/models/registry.ts `purgeHosts`). */
  purgedEveryone: boolean('purged_everyone').notNull().default(false),
})

/**
 * A workspace of the organisation (the `workspace_*` items of the registry stream). Each field keeps the value with the greatest
 * (time, item): the name (`name_at`, `name_item`) and the parent (`parent_at`, `parent_item`), so a rename and a move do not
 * affect each other and the rows do not depend on the order of arrival. A creation sets both. A rename or a move that arrives
 * before the creation makes the row without a creator (`created_item` is null: the workspace does not exist for the tree until the
 * creation arrives). The tree, with the tombstones, is resolved at reading (server/lib/workspaces.ts); nothing is deleted from here.
 */
export const registryWorkspace = pgTable('registry_workspace', {
  workspaceId: text('workspace_id').primaryKey(),
  name: text('name'),
  nameAt: timestamp('name_at').notNull(),
  nameItem: bigint('name_item', { mode: 'number' }).notNull(),
  /** Null: the top level. */
  parentId: text('parent_id'),
  parentAt: timestamp('parent_at').notNull(),
  parentItem: bigint('parent_item', { mode: 'number' }).notNull(),
  /** `created_by` of the application (its local user label), and the user and device that uploaded the earliest creation. */
  createdBy: text('created_by'),
  createdUserId: text('created_user_id'),
  createdDeviceId: text('created_device_id'),
  createdAt: timestamp('created_at'),
  createdItem: bigint('created_item', { mode: 'number' }),
  /** The user of the first stored item (the smallest `owner_item`) that touched the row (a creation, a rename or a move): whose share of the limit it uses. */
  ownerUserId: text('owner_user_id'),
  ownerItem: bigint('owner_item', { mode: 'number' }),
})

/**
 * The tombstone of a deleted workspace (`workspace_deleted`): where its members go (`moved_to`, null: "No workspace"). The earliest
 * (time, item) wins and it is final: a later rename or move of the workspace has no effect on the tree.
 */
export const registryWorkspaceDeleted = pgTable('registry_workspace_deleted', {
  workspaceId: text('workspace_id').primaryKey(),
  movedTo: text('moved_to'),
  deletedAt: timestamp('deleted_at').notNull(),
  deletedItem: bigint('deleted_item', { mode: 'number' }).notNull(),
  deletedUserId: text('deleted_user_id'),
  deletedDeviceId: text('deleted_device_id'),
})

/**
 * The workspace an agent was started in, by conversation (the audit record `agent_launch_workspace`): how the audit records and the
 * incidents of a conversation are found for a workspace. The earliest (time, item) of a conversation wins.
 */
export const registryLaunchWorkspace = pgTable(
  'registry_launch_workspace',
  {
    conversation: text('conversation').notNull(),
    /** Who sent the record: it says nothing about a conversation of the same name in another user's records. */
    userId: text('user_id').notNull(),
    workspaceId: text('workspace_id').notNull(),
    at: timestamp('at').notNull(),
    item: bigint('item', { mode: 'number' }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.conversation, t.userId] }), index('registry_launch_workspace_idx').on(t.workspaceId)],
)

/** A host record of one station (each station has its own host identifiers; fingerprints tie them together). */
export const registryHost = pgTable(
  'registry_host',
  {
    hostId: text('host_id').primaryKey(),
    machineName: text('machine_name'),
    nameAt: timestamp('name_at').notNull(),
    nameItem: bigint('name_item', { mode: 'number' }).notNull(),
    /** The name a person gave the machine, shown instead of `machine_name`; the latest (time, item) wins. */
    givenName: text('given_name'),
    givenNameAt: timestamp('given_name_at'),
    givenNameItem: bigint('given_name_item', { mode: 'number' }),
    firstSeenAt: timestamp('first_seen_at').notNull(),
    lastSeenAt: timestamp('last_seen_at').notNull(),
    lastSeenItem: bigint('last_seen_item', { mode: 'number' }).notNull(),
    lastSeenUserId: text('last_seen_user_id').notNull(),
    lastSeenDeviceId: text('last_seen_device_id').notNull(),
    /**
     * What the record is: `host` (a machine), `cluster` or `cloud_account`. It comes from the `host_created` item of the
     * earliest (`kind_at`, `kind_item`); a record whose creation has not arrived is a `host` with no `kind_item`.
     */
    kind: text('kind').notNull().default('host'),
    /** Who runs a cluster or an account: `aws`, `azure` or `gcp`; null for a machine and for a cluster of one's own. */
    provider: text('provider'),
    kindAt: timestamp('kind_at'),
    kindItem: bigint('kind_item', { mode: 'number' }),
    /** The workspace of a host record that is in no system (the latest `host_workspace_set`), as `registrySystem.workspaceId`. Ignored while the record is placed in a system. */
    workspaceId: text('workspace_id'),
    workspaceAt: timestamp('workspace_at'),
    workspaceItem: bigint('workspace_item', { mode: 'number' }),
  },
  (t) => [index('registry_host_workspace_idx').on(t.workspaceId)],
)

/**
 * One placement: a host record in a system. A host has zero or more. Per pair the latest (`at`, `item`) wins, and the
 * placement is current when `assigned` is true. The sources are `host_assigned` / `host_unassigned` of the registry
 * stream and, for stations that predate placements, `kb` items (see server/lib/models/apply.ts): a fact of a system
 * writes "assigned" at the epoch, so that any registry item for the pair beats it.
 */
export const registryPlacement = pgTable(
  'registry_placement',
  {
    hostId: text('host_id').notNull(),
    systemId: text('system_id').notNull(),
    assigned: boolean('assigned').notNull(),
    at: timestamp('at').notNull(),
    item: bigint('item', { mode: 'number' }).notNull(),
    /**
     * The latest (`ended_at`, `ended_item`) of an unassignment of the pair. The scope and the mark of a placement end with
     * its `host_unassigned` (as in the application), so a scope or a mark counts only when it is later than this.
     */
    endedAt: timestamp('ended_at'),
    endedItem: bigint('ended_item', { mode: 'number' }),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.systemId] }), index('registry_placement_system_idx').on(t.systemId)],
)

/** A certificate authority (`SHA256:...`) a cluster's API server was seen with: a set, and only a hint of the identity. */
export const registryAuthority = pgTable(
  'registry_authority',
  { hostId: text('host_id').notNull(), authority: text('authority').notNull() },
  (t) => [primaryKey({ columns: [t.hostId, t.authority] })],
)

/**
 * The scope of a placement of a cluster or an account (`placement_scope_set`): the whole scope, the latest (`at`, `item`)
 * of the pair wins. Empty lists are the whole record. It counts only while it is later than the placement's
 * `ended_at` / `ended_item` (see `registryPlacement`).
 */
export const registryScope = pgTable(
  'registry_scope',
  {
    hostId: text('host_id').notNull(),
    systemId: text('system_id').notNull(),
    namespaces: jsonb('namespaces').notNull().default([]),
    regions: jsonb('regions').notNull().default([]),
    /** Of an Azure subscription: the resource groups a resource may be in (any of them). */
    resourceGroups: jsonb('resource_groups').notNull().default([]),
    /** `{key: value}`. */
    tags: jsonb('tags').notNull().default({}),
    at: timestamp('at').notNull(),
    item: bigint('item', { mode: 'number' }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.systemId] }), index('registry_scope_system_idx').on(t.systemId)],
)

/**
 * The mark "production" of a record (`system_id` is the nil UUID) or of a placement (`production_mark_set`): `suggested`,
 * `confirmed` or null when it was removed; the latest (`at`, `item`) of the pair wins. A placement's mark counts only while
 * it is later than the placement's `ended_at` / `ended_item`.
 */
export const registryProduction = pgTable(
  'registry_production',
  {
    hostId: text('host_id').notNull(),
    systemId: text('system_id').notNull(),
    mark: text('mark'),
    at: timestamp('at').notNull(),
    item: bigint('item', { mode: 'number' }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.systemId] }), index('registry_production_system_idx').on(t.systemId)],
)

/** A public fingerprint of a host (an SSH host key's SHA256, an RDP certificate's). */
export const registryFingerprint = pgTable(
  'registry_fingerprint',
  {
    hostId: text('host_id').notNull(),
    kind: text('kind').notNull(),
    value: text('value').notNull(),
    algorithm: text('algorithm'),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.kind, t.value] }), index('registry_fingerprint_value_idx').on(t.kind, t.value)],
)

/**
 * A core a host record's machine was reached from (the `host_reached` items of the registry stream): one row per host
 * record and core instance. The latest (`last_connected_at`, `last_item`) wins the labels (the core's computer and
 * account), so the row does not depend on the order in which devices' batches arrive.
 */
export const registryReach = pgTable(
  'registry_reach',
  {
    hostId: text('host_id').notNull(),
    instance: text('instance').notNull(),
    coreHost: text('core_host').notNull(),
    account: text('account').notNull(),
    lastConnectedAt: timestamp('last_connected_at').notNull(),
    lastItem: bigint('last_item', { mode: 'number' }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.instance] })],
)

export const registryAddress = pgTable(
  'registry_address',
  {
    hostId: text('host_id').notNull(),
    address: text('address').notNull(),
    firstSeenAt: timestamp('first_seen_at').notNull(),
    lastSeenAt: timestamp('last_seen_at').notNull(),
  },
  (t) => [primaryKey({ columns: [t.hostId, t.address] })],
)
