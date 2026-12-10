// `npm run migrate`: brings the database schema up to date. The server never migrates by itself.
import { fileURLToPath } from 'node:url'
import { migrate } from 'drizzle-orm/node-postgres/migrator'
import { createDb } from '../server/lib/db'
import { ensureModels } from '../server/lib/models/rebuild'
import { ConfigError } from "../server/lib/env"

try {
  // Only the database address is needed here; the secret is not read.
  const databaseUrl = process.env.DATABASE_URL?.trim()
  if (!databaseUrl) throw new ConfigError('DATABASE_URL is not set (for example postgres://user:password@host:5432/dbname).')
  const { db, pool } = createDb(databaseUrl)
  await migrate(db, { migrationsFolder: fileURLToPath(new URL('../drizzle', import.meta.url)) })
  // The read models of the manager's views are built from the stored items: carry existing data over (no-op when current).
  const replayed = await ensureModels(db)
  if (replayed !== null) console.log(`Read models rebuilt from ${replayed} stored item(s).`)
  await pool.end()
  console.log('Migrations are up to date.')
} catch (error) {
  console.error(`migrate failed: ${(error as Error).message}`)
  process.exit(1)
}
