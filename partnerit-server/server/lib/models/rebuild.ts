// Keeping the read models: at intake (`applyToModels`, called by storeBatch in its transaction) and by replaying every
// stored item (`rebuildModels`). `ensureModels` rebuilds when the models were built by other folding rules or never
// (migration step, `npm run rebuild-models`).
import { asc, gt, sql } from 'drizzle-orm'
import type { Db } from '../db'
import {
  auditRecord, beadsDatabase, beadsIssue, incident, kbDocumentVersion, kbFact, kbHost, kbNote, kbSystem, kbSystemUser, readModelState, registryAddress,
  registryFingerprint, registryHost, registryPlacement, registrySystem, syncItem,
} from '../../db/schema'
import { applyItems, type Conn } from './apply'
import type { ModelItem } from './util'

/** Raise it when a folding rule or a model table changes: the next `ensureModels` rebuilds. */
export const MODELS_VERSION = 3
const STATE_NAME = 'sync-models'
const PAGE = 500

/** Every table that is a model (for the rebuild and for the equality test). */
export const MODEL_TABLES = [incident, auditRecord, beadsDatabase, beadsIssue, kbSystem, kbSystemUser, kbHost, kbFact, kbNote, kbDocumentVersion,
  registrySystem, registryHost, registryFingerprint, registryAddress, registryPlacement] as const

const lock = (shared: boolean) => (shared ? sql`select pg_advisory_xact_lock_shared(hashtextextended('sync-models', 0))` : sql`select pg_advisory_xact_lock(hashtextextended('sync-models', 0))`)

/**
 * Folds the items an intake transaction has just stored. A failure of the folding must not refuse the upload: it is
 * rolled back to a savepoint and logged (rule or table, never a payload), and the models are repaired by a rebuild.
 */
export async function applyToModels(tx: Conn, items: ModelItem[]): Promise<void> {
  if (items.length === 0) return
  await tx.execute(lock(true))
  try {
    await tx.transaction((savepoint) => applyItems(savepoint, items))
  } catch (error) {
    console.error(`read models: folding ${items.length} item(s) failed (${(error as Error).message.slice(0, 200)}); run \`npm run rebuild-models\``)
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
