// The state of the database for the public health route. One small pool serves every request, a check that is running is shared by
// the requests that arrive meanwhile, and its answer is kept for a few seconds, so the route cannot be used to open many
// connections or to make the database do many checks.
import { createDb, type Db } from './db'
import { checkSchema, type JournalEntry, type SchemaState } from './schema-check'

export interface DatabaseHealth {
  database: 'ok' | 'unreachable'
  schema: 'current' | 'missing' | 'older' | 'newer' | 'unknown'
}

/** How long an answer is kept. */
export const HEALTH_KEPT_MS = 3000

let pool: { db: Db; end: () => Promise<void> } | undefined
let kept: { at: number; value: DatabaseHealth } | undefined
let running: Promise<DatabaseHealth> | undefined

const stateOf = (state: SchemaState): DatabaseHealth => {
  if (state.ok) return { database: 'ok', schema: 'current' }
  if (state.reason.includes('cannot be queried')) return { database: 'unreachable', schema: 'unknown' }
  return { database: 'ok', schema: state.reason.includes('no schema') ? 'missing' : state.reason.includes('older') ? 'older' : 'newer' }
}

/** Checks the database (one connection at most, a few seconds to connect) against the journal of this build. */
export async function databaseHealth(databaseUrl: string, journal: JournalEntry[], now = Date.now()): Promise<DatabaseHealth> {
  if (kept && now - kept.at < HEALTH_KEPT_MS) return kept.value
  running ??= (async () => {
    try {
      if (!pool) {
        const created = createDb(databaseUrl, { max: 1, connectionTimeoutMillis: 3000 })
        pool = { db: created.db, end: () => created.pool.end() }
      }
      const value = stateOf(await checkSchema(pool.db, journal))
      kept = { at: Date.now(), value }
      return value
    } finally {
      running = undefined
    }
  })()
  return running
}

/** Forgets the pool and the kept answer; for tests. */
export async function resetHealth(): Promise<void> {
  await running?.catch(() => {})
  kept = undefined
  await pool?.end().catch(() => {})
  pool = undefined
}
