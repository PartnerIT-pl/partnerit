// `npm run rebuild-models`: empties the read models of the manager's views and folds every stored item again.
// Safe to run any time; the intake waits while it runs.
import { createDb } from '../server/lib/db'
import { ConfigError } from '../server/lib/env'
import { rebuildModels } from '../server/lib/models/rebuild'

try {
  const databaseUrl = process.env.DATABASE_URL?.trim()
  if (!databaseUrl) throw new ConfigError('DATABASE_URL is not set (for example postgres://user:password@host:5432/dbname).')
  const { db, pool } = createDb(databaseUrl)
  const replayed = await rebuildModels(db)
  await pool.end()
  console.log(`Read models rebuilt from ${replayed} stored item(s).`)
} catch (error) {
  console.error(`rebuild-models failed: ${(error as Error).message}`)
  process.exit(1)
}
