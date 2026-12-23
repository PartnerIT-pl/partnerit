import { drizzle } from 'drizzle-orm/node-postgres'
import pg from 'pg'
import * as schema from '../db/schema'

export type Db = ReturnType<typeof createDb>['db']

export function createDb(databaseUrl: string, options: { max?: number; connectionTimeoutMillis?: number } = {}) {
  const pool = new pg.Pool({ connectionString: databaseUrl, max: options.max ?? 10, connectionTimeoutMillis: options.connectionTimeoutMillis })
  // An idle client that loses its connection must not take the process down.
  pool.on('error', (error) => console.error('database pool error:', error.message))
  const db = drizzle(pool, { schema })
  return { pool, db, schema }
}
