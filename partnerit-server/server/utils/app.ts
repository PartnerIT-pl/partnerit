// The process-wide application: configuration, database and authorization server. Built once, after the schema check.
import journal from '../../drizzle/meta/_journal.json'
import { createAuth, type Auth } from '../lib/auth'
import { createDb, type Db } from '../lib/db'
import { DEFAULT_DELEGATION_TICKET_MAX_AGE_SECONDS, DEFAULT_REFRESH_REUSE_SECONDS } from '../lib/constants'
import { loadEnv, type Env } from '../lib/env'
import { checkSchema, type SchemaState } from '../lib/schema-check'

export interface App {
  env: Env
  db: Db
  auth: Auth
}

let starting: Promise<App> | undefined

async function start(): Promise<App> {
  const env = loadEnv(!import.meta.dev)
  const { db } = createDb(env.databaseUrl)
  // The check comes before `createAuth`: constructing the authorization server touches the database, and on an empty
  // database that error would hide the real cause.
  const state = await checkSchema(db, journal.entries)
  if (!state.ok) throw new Error(state.reason)
  const reuse = Number(process.env.REFRESH_REUSE_SECONDS ?? DEFAULT_REFRESH_REUSE_SECONDS)
  const maxAge = Number(process.env.DELEGATION_MAX_TICKET_AGE_SECONDS ?? DEFAULT_DELEGATION_TICKET_MAX_AGE_SECONDS)
  const auth = createAuth(db, env, {
    refreshReuseSeconds: Number.isFinite(reuse) && reuse >= 0 ? reuse : DEFAULT_REFRESH_REUSE_SECONDS,
    delegationTicketMaxAgeSeconds: Number.isFinite(maxAge) && maxAge > 0 ? maxAge : DEFAULT_DELEGATION_TICKET_MAX_AGE_SECONDS,
  })
  return { env, db, auth }
}

/** Resolves when the server is configured and the schema is current; rejects (and the process exits) otherwise. */
export function getApp(): Promise<App> {
  starting ??= start()
  return starting
}

/** A read-only look at the database for the health route; builds nothing. */
export async function inspectDatabase(): Promise<{ database: 'ok' | 'unreachable'; schema: 'current' | 'missing' | 'older' | 'newer' | 'unknown' }> {
  let env: Env
  try {
    env = loadEnv(!import.meta.dev)
  } catch {
    return { database: 'unreachable', schema: 'unknown' }
  }
  const { db, pool } = createDb(env.databaseUrl)
  try {
    const state: SchemaState = await checkSchema(db, journal.entries)
    if (state.ok) return { database: 'ok', schema: 'current' }
    if (state.reason.includes('cannot be queried')) return { database: 'unreachable', schema: 'unknown' }
    const schema = state.reason.includes('no schema') ? 'missing' : state.reason.includes('older') ? 'older' : 'newer'
    return { database: 'ok', schema }
  } finally {
    await pool.end().catch(() => {})
  }
}
