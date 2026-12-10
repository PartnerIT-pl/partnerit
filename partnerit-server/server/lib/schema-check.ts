// Start-up check: the database must have exactly the migrations this build of the server was made with.
// The expected list is the Drizzle journal (drizzle/meta/_journal.json), which Nitro compiles into the build.
import { sql } from 'drizzle-orm'
import type { Db } from './db'

export interface JournalEntry {
  when: number
  tag: string
}

export const MIGRATION_HINT = 'Run `npm run migrate` (with DATABASE_URL set) and start the server again.'

export type SchemaState =
  | { ok: true }
  | { ok: false; reason: string }

/** Compares the applied migrations (table drizzle.__drizzle_migrations) with the journal of this build. */
export async function checkSchema(db: Db, journal: JournalEntry[]): Promise<SchemaState> {
  let applied: Array<{ created_at: string | number }>
  try {
    const result = await db.execute(sql`select created_at from drizzle.__drizzle_migrations order by created_at`)
    applied = result.rows as typeof applied
  } catch (error) {
    const code = (error as { cause?: { code?: string }; code?: string }).cause?.code ?? (error as { code?: string }).code
    if (code === '42P01' || code === '3F000') {
      return { ok: false, reason: `the database has no schema yet (migrations have never been applied). ${MIGRATION_HINT}` }
    }
    return { ok: false, reason: `the database cannot be queried: ${(error as Error).message}` }
  }
  const appliedWhen = applied.map((row) => Number(row.created_at))
  const expectedWhen = journal.map((entry) => entry.when)
  const missing = expectedWhen.filter((when) => !appliedWhen.includes(when))
  if (missing.length > 0) {
    return {
      ok: false,
      reason: `the database schema is older than this server (${appliedWhen.length} of ${expectedWhen.length} migrations applied). ${MIGRATION_HINT}`,
    }
  }
  if (appliedWhen.some((when) => !expectedWhen.includes(when))) {
    return { ok: false, reason: 'the database schema is newer than this server (it has migrations this build does not know). Deploy the matching server version.' }
  }
  return { ok: true }
}
