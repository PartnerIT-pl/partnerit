// `npm run migrate`: brings the database schema up to date. The server never migrates by itself.
import { fileURLToPath } from 'node:url'
import { migrate } from 'drizzle-orm/node-postgres/migrator'
import { createDb } from '../server/lib/db'
import { describeFailure, ensureModelsReport } from '../server/lib/models/rebuild'
import { ConfigError } from "../server/lib/env"

// The migrations folder is the build's own; MIGRATIONS_FOLDER lets the tests start from the schema of an earlier version.
const folder = process.env.MIGRATIONS_FOLDER?.trim() || fileURLToPath(new URL('../drizzle', import.meta.url))

try {
  // Only the database address is needed here; the secret is not read.
  const databaseUrl = process.env.DATABASE_URL?.trim()
  if (!databaseUrl) throw new ConfigError('DATABASE_URL is not set (for example postgres://user:password@host:5432/dbname).')
  const { db, pool } = createDb(databaseUrl)
  await migrate(db, { migrationsFolder: folder })
  // The read models of the manager's views are built from the stored items: carry existing data over (no-op when current).
  // The schema is committed by now, so a failure of this step does not fail the migration (the server needs the schema, not
  // a finished rebuild): it is reported without the rows' content, and `npm run rebuild-models` repeats it. An item the
  // models cannot hold is skipped and counted by the rebuild itself.
  try {
    const rebuilt = await ensureModelsReport(db)
    if (rebuilt !== null) console.log(`Read models rebuilt from ${rebuilt.replayed} stored item(s)${rebuilt.skipped > 0 ? `; ${rebuilt.skipped} could not be folded and were left out` : ''}.`)
  } catch (error) {
    console.error(`The read models could not be rebuilt (${describeFailure(error)}); the schema is up to date. Run \`npm run rebuild-models\`.`)
  }
  await pool.end()
  console.log('Migrations are up to date.')
} catch (error) {
  // Only the schema step and the configuration can fail here (the rebuild above is reported on its own): their messages name statements and settings, not rows.
  console.error(`migrate failed: ${(error as Error).message}`)
  process.exit(1)
}
