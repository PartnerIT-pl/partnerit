// `npm run rebuild-models`: empties the read models of the manager's views and folds every stored item again.
// Safe to run any time; the intake waits while it runs. An item the models cannot hold is skipped and counted.
import { createDb } from '../server/lib/db'
import { ConfigError } from '../server/lib/env'
import { describeFailure, rebuildModelsReport } from '../server/lib/models/rebuild'

try {
  const databaseUrl = process.env.DATABASE_URL?.trim()
  if (!databaseUrl) throw new ConfigError('DATABASE_URL is not set (for example postgres://user:password@host:5432/dbname).')
  const { db, pool } = createDb(databaseUrl)
  const { replayed, skipped } = await rebuildModelsReport(db)
  await pool.end()
  console.log(`Read models rebuilt from ${replayed} stored item(s)${skipped > 0 ? `; ${skipped} could not be folded and were left out` : ''}.`)
} catch (error) {
  // A configuration error says what to set. Any other message may quote a row of the database, so only its code is shown.
  console.error(`rebuild-models failed: ${error instanceof ConfigError ? error.message : describeFailure(error)}`)
  process.exit(1)
}
