// Keeping the read models: at intake (`applyToModels`, called by storeBatch in its transaction) and by replaying every
// stored item (`rebuildModels`). `ensureModels` rebuilds when the models were built by other folding rules or never
// (migration step, `npm run rebuild-models`).
import { and, asc, eq, gt, inArray, isNull, ne, or, sql, type SQL } from 'drizzle-orm'
import type { Db } from '../db'
import {
  auditRecord, beadsDatabase, beadsIssue, incident, kbAccessDeleted, kbAgentFact, kbDocumentVersion, kbFact, kbFactGone, kbHost, kbNote, kbSystem, kbSystemUser, readModelState, recordOwner, registryAddress,
  registryAuthority, registryFingerprint, registryHost, registryHostDeleted, registryPlacement, registryProduction, registryReach, registryScope, registrySystem, registrySystemDeleted, registryWorkspace, registryWorkspaceDeleted, registryLaunchWorkspace, syncItem,
} from '../../db/schema'
import { applyItems, applyOwners, type Conn } from './apply'
import type { ModelItem } from './util'

/** Raise it when a folding rule or a model table changes: the next `ensureModels` rebuilds. 19: notes and scopes are kept whole (they were cut to 8000 characters, 50 references, 32 namespaces, 8 regions and 8 tags). 20: a system has a list of groups (`areas`) instead of one `area`. 21: a placement's scope has `resource_groups` (Azure). 22: a time in a payload more than 15 minutes after the item was received counts as the time it was received. 23: a number beyond the `integer` columns is held at their ends and a time outside the years 1970 to 9999 is no time. 24: an agent's fact is kept per user, and it is the person's only when its author names the sender's account. 25: a deletion of a system or a host record by a user who did not create it and is neither manager nor administrator takes away only that user's rows. 26: no more than 5000 workspaces and tombstones are stored, and no parent that would make a chain of more than 64 workspaces. 27: no more than 500 workspaces of one user count against the limit, deleted ones are not counted, a chain that is a cycle ends where it comes round, a stranger's deletion leaves the placements as they were, and a deletion accepted for everybody stays so. 28: a text is cut at whole characters, so a label cut inside a surrogate pair is kept (an item with one was skipped). 29: a note or an agent's fact whose author names another account is stored as relayed by its sender. 30: the first reporter of a system or a host record (`record_owner`) is the only one who gets the right to read it (`kb_system_user`) and who places a host in a system or takes it out; the latest fact of a host that a download describes is the latest of the host's or the system's first reporter. 31: the value of a fact is text, a number, yes or no, a list of texts or nothing, as the application writes it; a fact with an object or another list is not stored. 32: an incident's tool name with a control, direction or other invisible character is left out of its context. 33: the first reporter of a record is the first among the accounts that still exist (a deleted account owns nothing). 34: a host record is written, and a core's connections are reported, only by the user who reported the record or the core first. 35: an identifier has one spelling (lower case), a report that a fact is gone counts for the sender's own facts, a system's creation is its first reporter's word and a deletion is for everybody only from a creator who is that, and a conversation's workspace is kept per user. 36: an access entry knows the forwards of a web panel (`kubernetes`, `aws_ssm`, `gcp_iap`, `azure_bastion`), `via` of a web entry, the binding states `needs_person`, `tool_missing` and `failed`, and rights up to 1000 bytes (such facts were ignored). 37: an access entry of a serial port has `core`, `serial_port` and `line` (such facts were ignored). 38: a serial entry has `ready_lines`, and a field of an access entry that the person emptied (an empty text) is stored and shows as no value (such facts were ignored). 39: a deletion of a host record follows at most 10000 merges. 40: only merges that can count for the deletion use that limit, each deleted record has its own when together they pass it, and for a record over it alone the senders who are not managers share it from the smallest upwards. 41: an incident's context says who allowed a blocked message with the value, and when it was sent (`sent_with_consent`). 42: a way into a host that its user deleted (`access_entry_deleted`) keeps nothing that this user's devices stated of it before. 43: a note is kept for each account that uploaded one under its identifier (only the first was). */
export const MODELS_VERSION = 43
const STATE_NAME = 'sync-models'
const PAGE = 500

/** Every table that is a model (for the rebuild and for the equality test). */
export const MODEL_TABLES = [incident, auditRecord, beadsDatabase, beadsIssue, kbSystem, kbSystemUser, recordOwner, kbHost, kbFact, kbFactGone, kbAgentFact, kbAccessDeleted, kbNote, kbDocumentVersion,
  registrySystem, registrySystemDeleted, registryHost, registryHostDeleted, registryFingerprint, registryAddress, registryPlacement, registryReach, registryAuthority, registryScope, registryProduction, registryWorkspace, registryWorkspaceDeleted, registryLaunchWorkspace] as const

const lock = (shared: boolean) => (shared ? sql`select pg_advisory_xact_lock_shared(hashtextextended('sync-models', 0))` : sql`select pg_advisory_xact_lock(hashtextextended('sync-models', 0))`)

/**
 * What may be logged of a failure of the folding: the class of the error and, for a database error, its SQLSTATE code,
 * table and constraint. Never its message or detail: they quote the offending value, which comes from a payload.
 */
export function describeFailure(error: unknown): string {
  const seen = new Set<unknown>()
  let current: unknown = error
  // Drizzle wraps the driver's error in `cause`; the SQLSTATE code is on the driver's error.
  while (current && typeof current === 'object' && !seen.has(current)) {
    seen.add(current)
    const e = current as { code?: unknown; table?: unknown; constraint?: unknown; cause?: unknown }
    if (typeof e.code === 'string' && /^[0-9A-Z]{5}$/.test(e.code)) {
      const safe = (value: unknown) => (typeof value === 'string' && /^[\w.]{1,63}$/.test(value) ? value : null)
      return [`sqlstate ${e.code}`, safe(e.table) && `table ${safe(e.table)}`, safe(e.constraint) && `constraint ${safe(e.constraint)}`].filter(Boolean).join(', ')
    }
    current = e.cause
  }
  return error instanceof Error && /^\w{1,64}$/.test(error.name) ? `${error.name}` : 'unknown error'
}

/** SQLSTATE classes of a failure that says nothing about an item: the connection, resources, operator intervention, a rolled back transaction (and one that is already aborted). */
const NOT_THE_ITEMS = /^(08|25|40|53|57|58|3D|3F)/

/** The SQLSTATE code of a database failure (Drizzle wraps the driver's error in `cause`), or undefined. */
function sqlstateOf(error: unknown): string | undefined {
  const seen = new Set<unknown>()
  for (let current: unknown = error; current && typeof current === 'object' && !seen.has(current); current = (current as { cause?: unknown }).cause) {
    seen.add(current)
    const code = (current as { code?: unknown }).code
    if (typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code)) return code
  }
  return undefined
}

/**
 * Folds `items` so that one the models cannot store never stops the others: the whole list is tried in a savepoint, and
 * when that fails the list is halved until the failing items stand alone. A failing item is skipped (its rows roll back
 * with its savepoint) and logged by its id, stream and number, its error code, table and constraint; never a message or a
 * payload. A failure that is not about the items (the connection, a deadlock) is thrown, because skipping would then hide
 * everything. Returns the number of items skipped; the stored item stays, so a rebuild skips it again.
 */
export async function foldIsolated(conn: Conn, items: ModelItem[]): Promise<number> {
  if (items.length === 0) return 0
  try {
    await conn.transaction((savepoint) => applyItems(savepoint, items))
    return 0
  } catch (error) {
    const code = sqlstateOf(error)
    if (code && NOT_THE_ITEMS.test(code)) throw error
    if (items.length === 1) {
      const item = items[0]!
      console.error(`read models: item ${item.id} (stream ${item.stream}, number ${item.number}) cannot be folded and is skipped (${describeFailure(error)})`)
      return 1
    }
    const half = items.length >> 1
    return (await foldIsolated(conn, items.slice(0, half))) + (await foldIsolated(conn, items.slice(half)))
  }
}

const FOLD_ATTEMPTS = 3
/** SQLSTATE class 40: the database rolled the statement back because of another transaction (a deadlock), not because of the items. */
const rolledBack = (error: unknown): boolean => sqlstateOf(error)?.startsWith('40') ?? false

/**
 * Folds the items an intake transaction has just stored. A failure of the folding must not refuse the upload: an item that
 * cannot be folded is skipped alone (see `foldIsolated`), and a failure that is not about the items is logged (error code,
 * table and constraint; never a message or a payload) and the models are repaired by a rebuild. A deadlock with another upload is
 * tried again; when it does not pass, the upload is refused, because the sender repeats a refused upload and never one that was taken.
 */
export async function applyToModels(tx: Conn, items: ModelItem[]): Promise<void> {
  if (items.length === 0) return
  await tx.execute(lock(true))
  try {
    for (let attempt = 1; ; attempt++) {
      try {
        // In a savepoint of its own: rolling back to it lets go of the rows the attempt had locked.
        await tx.transaction((savepoint) => foldIsolated(savepoint, items))
        return
      } catch (error) {
        if (!rolledBack(error) || attempt === FOLD_ATTEMPTS) throw error
      }
    }
  } catch (error) {
    if (rolledBack(error)) throw error
    console.error(`read models: folding ${items.length} item(s) failed (${describeFailure(error)}); run \`npm run rebuild-models\``)
  }
}

export interface RebuildReport {
  /** Items read from `sync_item`, the skipped ones included. */
  replayed: number
  /** Items that could not be folded and were left out of the models. */
  skipped: number
}

/** The system id of "no system": every user's own bucket of unplaced facts, not a record with a first reporter. */
const NIL = '00000000-0000-0000-0000-000000000000'

/**
 * Gives the records a deleted account reported first to the first reporter among the accounts that remain, with the rows a
 * full rebuild would give but without emptying the models. Call it after the account's row is gone.
 *
 * Only the first reporter's word writes a host record (with its placements and a core's connections) and the values a
 * system was created with (`applyOwners`, server/lib/models/registry.ts), so only the rows of the records the account owned
 * can differ: they are removed and folded again from the stored items about them. A system's owner rows are also decided by
 * the `kb` items that name it; those are read for their offer only, because folding a part of a host's moves would undo
 * the later ones. Blocks the intake while it runs. Returns the number of items read.
 */
export async function releaseRecordsOf(db: Db, userId: string): Promise<number> {
  return db.transaction(async (tx) => {
    await tx.execute(lock(false))
    await tx.delete(kbSystemUser).where(and(eq(kbSystemUser.userId, userId), ne(kbSystemUser.systemId, NIL)))
    const owned = await tx.delete(recordOwner).where(eq(recordOwner.userId, userId)).returning()
    const of = (kind: string) => owned.filter((r) => r.kind === kind).map((r) => r.recordId)
    const [systems, hosts, cores] = [of('system'), of('host'), of('core')]
    if (systems.length + hosts.length + cores.length === 0) return 0

    if (systems.length) await tx.delete(registrySystem).where(inArray(registrySystem.systemId, systems))
    if (hosts.length) for (const table of [registryPlacement, registryScope, registryProduction, registryAuthority, registryReach, registryAddress, registryFingerprint, registryHost]) await tx.delete(table).where(inArray(table.hostId, hosts))
    // A core's connections are stored only for hosts of the same first reporter, so they went with the hosts.

    // As the folds read an identifier: cut to 200 characters, and in any spelling of its letters' case (reading more is harmless).
    const named = (value: SQL, ids: string[]): SQL => sql`lower(left(${value}, 200)) = any(${sql.param(ids.map((id) => id.toLowerCase()))}::text[])`
    const p = syncItem.payload
    const documents = hosts.map((id) => `host:${id}`)
    const registry = and(eq(syncItem.stream, 'registry'), or(
      and(named(sql`${p}->>'system_id'`, systems), sql`coalesce(${syncItem.kind}, '') not like 'workspace\\_%'`),
      named(sql`${p}->>'host_id'`, hosts),
      and(eq(syncItem.kind, 'host_reached'), sql`${p}->>'instance' = any(${sql.param(cores)}::text[])`),
    ))!
    const ofHosts = and(eq(syncItem.stream, 'kb'), or(
      named(sql`${p}->>'host_id'`, hosts), named(sql`${p}->'fact'->>'host_id'`, hosts),
      named(sql`${p}->>'document_id'`, documents), named(sql`${p}->'note'->>'document_id'`, documents),
    ))!
    const ofSystems = and(eq(syncItem.stream, 'kb'), named(sql`${p}->>'system_id'`, systems))!

    let read = 0
    const pages = async (where: SQL, fold: (page: ModelItem[]) => Promise<unknown>) => {
      let after = 0
      for (;;) {
        const page = await tx.select().from(syncItem).where(and(gt(syncItem.id, after), isNull(syncItem.rejectedRule), where)).orderBy(asc(syncItem.id)).limit(PAGE)
        if (page.length === 0) return
        await fold(page)
        after = page[page.length - 1]!.id
        read += page.length
      }
    }
    // The owners first: what a fold writes depends on who is first among all the items, not only among those folded so far.
    await pages(or(registry, ofHosts, ofSystems)!, (page) => applyOwners(tx, page))
    await pages(or(registry, ofHosts)!, (page) => foldIsolated(tx, page))
    return read
  })
}

/** Empties the models and replays every stored item. Blocks the intake for its duration (one transaction). An item that cannot be folded is skipped and counted. */
export async function rebuildModelsReport(db: Db): Promise<RebuildReport> {
  return db.transaction(async (tx) => {
    await tx.execute(lock(false))
    for (const table of MODEL_TABLES) await tx.delete(table)
    let after = 0
    let replayed = 0
    let skipped = 0
    for (;;) {
      const page = await tx.select().from(syncItem).where(gt(syncItem.id, after)).orderBy(asc(syncItem.id)).limit(PAGE)
      if (page.length === 0) break
      skipped += await foldIsolated(tx, page)
      after = page[page.length - 1]!.id
      replayed += page.length
    }
    await tx
      .insert(readModelState)
      .values({ name: STATE_NAME, version: MODELS_VERSION })
      .onConflictDoUpdate({ target: readModelState.name, set: { version: MODELS_VERSION, rebuiltAt: sql`now()` } })
    return { replayed, skipped }
  })
}

/** Like `rebuildModelsReport`; returns the number of items replayed. */
export async function rebuildModels(db: Db): Promise<number> {
  return (await rebuildModelsReport(db)).replayed
}

/** Rebuilds when the models are missing or of another version. Returns what the rebuild did, or null when they were current. */
export async function ensureModelsReport(db: Db): Promise<RebuildReport | null> {
  const [state] = await db.select().from(readModelState)
  if (state && state.version === MODELS_VERSION) return null
  return rebuildModelsReport(db)
}

/** Rebuilds when the models are missing or of another version. Returns the number of items replayed, or null when they were current. */
export async function ensureModels(db: Db): Promise<number | null> {
  return (await ensureModelsReport(db))?.replayed ?? null
}
