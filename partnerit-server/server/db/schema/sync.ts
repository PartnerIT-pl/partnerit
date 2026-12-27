// Tables of the synchronisation intake (POST /api/sync/batch). No foreign keys to the user and device tables on purpose:
// uploaded evidence stays when a user is deleted.
import { sql } from 'drizzle-orm'
import { bigint, bigserial, index, jsonb, pgTable, primaryKey, text, timestamp, uniqueIndex } from 'drizzle-orm/pg-core'

/** Where each stream of each device stands: the highest stored number (the stream has no gaps) and, for `audit`, its chain head. */
export const syncStream = pgTable(
  'sync_stream',
  {
    deviceId: text('device_id').notNull(),
    stream: text('stream').notNull(),
    lastNumber: bigint('last_number', { mode: 'number' }).notNull().default(0),
    /** Hash of the last audit record (`audit` only); the next record must name it as `prev`. */
    lastHash: text('last_hash'),
    updatedAt: timestamp('updated_at').notNull().defaultNow(),
  },
  (table) => [primaryKey({ columns: [table.deviceId, table.stream] })],
)

/**
 * One uploaded item. `payload` is empty only for an item the secret check refused (`rejected_rule` names the rule); the
 * row keeps the number so the stream stays gapless. `subject` and `object` are the identifiers the stream is indexed by:
 * beads: database id and journal sequence; incidents: incident id; kb: system id and fact or document id; audit: none and
 * the record's `seq`, except for a merge of two host records (`kb_host_merged`: the absorbed record and the kept one) and a
 * move of hosts (`hosts_moved`: the system they left and the one they went to).
 */
export const syncItem = pgTable(
  'sync_item',
  {
    id: bigserial('id', { mode: 'number' }).primaryKey(),
    deviceId: text('device_id').notNull(),
    userId: text('user_id').notNull(),
    stream: text('stream').notNull(),
    number: bigint('number', { mode: 'number' }).notNull(),
    sha256: text('sha256').notNull(),
    receivedAt: timestamp('received_at').notNull().defaultNow(),
    kind: text('kind'),
    subject: text('subject'),
    object: text('object'),
    payload: jsonb('payload'),
    rejectedRule: text('rejected_rule'),
  },
  (table) => [
    uniqueIndex('sync_item_device_stream_number_uidx').on(table.deviceId, table.stream, table.number),
    index('sync_item_stream_subject_idx').on(table.stream, table.subject, table.object),
    index('sync_item_user_received_idx').on(table.userId, table.receivedAt),
    // The events of one issue (GET /api/manager/issues/...): the Beads stream is indexed by database, not by issue.
    index('sync_item_beads_issue_idx')
      .on(table.deviceId, table.subject, sql`(${table.payload}->>'issue_id')`)
      .where(sql`${table.stream} = 'beads'`),
    // The merges of host records, in both directions (server/lib/models/registry.ts `mergesOf`): what a record absorbed and what absorbed it.
    // Each names its own column in the condition, which only a lookup by that column meets: without it the planner may take the index of the
    // other direction (they look the same to it before the table is analysed) and read it whole at every step.
    index('sync_item_merged_into_idx').on(table.object).where(sql`${table.stream} = 'audit' and ${table.kind} = 'kb_host_merged' and ${table.object} is not null`),
    index('sync_item_merged_from_idx').on(table.subject).where(sql`${table.stream} = 'audit' and ${table.kind} = 'kb_host_merged' and ${table.subject} is not null`),
  ],
)

/** Things a manager has to look at: a repeat that differs from the stored item, a broken audit chain, a refused payload. */
export const syncFlag = pgTable(
  'sync_flag',
  {
    id: bigserial('id', { mode: 'number' }).primaryKey(),
    /** `conflict`, `chain_break` or `secret_suspected`. */
    kind: text('kind').notNull(),
    deviceId: text('device_id').notNull(),
    userId: text('user_id').notNull(),
    stream: text('stream').notNull(),
    number: bigint('number', { mode: 'number' }).notNull(),
    /** The offered hash for a conflict (so a retry is not flagged twice); empty for the other kinds. */
    fingerprint: text('fingerprint').notNull().default(''),
    detail: jsonb('detail').notNull(),
    createdAt: timestamp('created_at').notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('sync_flag_item_kind_uidx').on(table.deviceId, table.stream, table.number, table.kind, table.fingerprint),
    index('sync_flag_created_idx').on(table.createdAt),
  ],
)

/**
 * A download of a system's description by a device (GET /api/sync/registry/systems/<id>, first page): who, from which
 * device, which system, when. Not a read model: it is a record of its own and is not rebuilt.
 */
export const registryDownload = pgTable(
  'registry_download',
  {
    id: bigserial('id', { mode: 'number' }).primaryKey(),
    userId: text('user_id').notNull(),
    deviceId: text('device_id').notNull(),
    systemId: text('system_id').notNull(),
    at: timestamp('at').notNull().defaultNow(),
  },
  (t) => [index('registry_download_at_idx').on(t.at), index('registry_download_system_idx').on(t.systemId)],
)
