// Keeping the read models: at intake (`applyToModels`, called by storeBatch in its transaction) and by replaying every
// stored item (`rebuildModels`). `ensureModels` rebuilds when the models were built by other folding rules or never
// (migration step, `npm run rebuild-models`).
import { asc, gt, sql } from 'drizzle-orm'
import type { Db } from '../db'
import {
  auditRecord, beadsDatabase, beadsIssue, incident, kbAgentFact, kbDocumentVersion, kbFact, kbFactGone, kbHost, kbNote, kbSystem, kbSystemUser, readModelState, registryAddress,
  registryAuthority, registryFingerprint, registryHost, registryHostDeleted, registryPlacement, registryProduction, registryReach, registryScope, registrySystem, registrySystemDeleted, registryWorkspace, registryWorkspaceDeleted, registryLaunchWorkspace, syncItem,
} from '../../db/schema'
import { applyItems, type Conn } from './apply'
import type { ModelItem } from './util'

/** Raise it when a folding rule or a model table changes: the next `ensureModels` rebuilds. 19: notes and scopes are kept whole (they were cut to 8000 characters, 50 references, 32 namespaces, 8 regions and 8 tags). 20: a system has a list of groups (`areas`) instead of one `area`. 21: a placement's scope has `resource_groups` (Azure). 22: a time in a payload more than 15 minutes after the item was received counts as the time it was received. */
export const MODELS_VERSION = 22
const STATE_NAME = 'sync-models'
const PAGE = 500

/** Every table that is a model (for the rebuild and for the equality test). */
export const MODEL_TABLES = [incident, auditRecord, beadsDatabase, beadsIssue, kbSystem, kbSystemUser, kbHost, kbFact, kbFactGone, kbAgentFact, kbNote, kbDocumentVersion,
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

/**
 * Folds the items an intake transaction has just stored. A failure of the folding must not refuse the upload: it is
 * rolled back to a savepoint and logged (error code, table and constraint; never a message or a payload), and the models are repaired by a rebuild.
 */
export async function applyToModels(tx: Conn, items: ModelItem[]): Promise<void> {
  if (items.length === 0) return
  await tx.execute(lock(true))
  try {
    await tx.transaction((savepoint) => applyItems(savepoint, items))
  } catch (error) {
    console.error(`read models: folding ${items.length} item(s) failed (${describeFailure(error)}); run \`npm run rebuild-models\``)
  }
}

/** Empties the models and replays every stored item. Blocks the intake for its duration (one transaction). Returns the number of items replayed. */
export async function rebuildModels(db: Db): Promise<number> {
  return db.transaction(async (tx) => {
    await tx.execute(lock(false))
    for (const table of MODEL_TABLES) await tx.delete(table)
    let after = 0
    let replayed = 0
    for (;;) {
      const page = await tx.select().from(syncItem).where(gt(syncItem.id, after)).orderBy(asc(syncItem.id)).limit(PAGE)
      if (page.length === 0) break
      await applyItems(tx, page)
      after = page[page.length - 1]!.id
      replayed += page.length
    }
    await tx
      .insert(readModelState)
      .values({ name: STATE_NAME, version: MODELS_VERSION })
      .onConflictDoUpdate({ target: readModelState.name, set: { version: MODELS_VERSION, rebuiltAt: sql`now()` } })
    return replayed
  })
}

/** Rebuilds when the models are missing or of another version. Returns the number of items replayed, or null when they were current. */
export async function ensureModels(db: Db): Promise<number | null> {
  const [state] = await db.select().from(readModelState)
  if (state && state.version === MODELS_VERSION) return null
  return rebuildModels(db)
}
