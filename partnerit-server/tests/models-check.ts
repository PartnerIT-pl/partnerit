// Compares the read models that the intake built item by item with the models a rebuild makes from `sync_item` alone,
// after every scenario of the end-to-end test has run (so the odd payloads of e2e-sync.mjs are in the data too). Also
// checks the carry-over of existing data: with the models emptied and their version row gone, `ensureModels` (the step
// `npm run migrate` ends with) makes them again, and a second call finds them current. Run by tests/e2e.sh as
// `npx tsx tests/models-check.ts` (DATABASE_URL set); prints one PASS/FAIL line per assertion.
import { count } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { MODEL_TABLES, ensureModels, rebuildModels } from '../server/lib/models/rebuild'
import { readModelState, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}

const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

async function dump(): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {}
  for (const table of MODEL_TABLES) {
    const rows = await db.select().from(table)
    // The table is named by its position and column count: enough to tell a difference in which table it is.
    out[`${MODEL_TABLES.indexOf(table)}`] = rows.map((row) => JSON.stringify(row)).sort()
  }
  return out
}
const names = ['incident', 'audit_record', 'beads_database', 'beads_issue', 'kb_system', 'kb_system_user', 'record_owner', 'kb_host', 'kb_fact', 'kb_fact_gone', 'kb_agent_fact', 'kb_access_deleted', 'kb_note', 'kb_document_version',
  'registry_system', 'registry_system_deleted', 'registry_host', 'registry_host_deleted', 'registry_fingerprint', 'registry_address', 'registry_placement', 'registry_reach', 'registry_authority', 'registry_scope', 'registry_production', 'registry_workspace', 'registry_workspace_deleted', 'registry_launch_workspace']
if (names.length !== MODEL_TABLES.length) throw new Error('the list of names does not match MODEL_TABLES')
const differences = (a: Record<string, string[]>, b: Record<string, string[]>) =>
  Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map((k) => names[Number(k)])

const [{ n: items }] = await db.select({ n: count() }).from(syncItem)
const incremental = await dump()
check(items > 0 && Object.values(incremental).every((rows) => rows.length > 0), `every model table holds rows after the scenarios (${items} stored items)`, names.filter((_, i) => incremental[String(i)]!.length === 0).join())

const replayed = await rebuildModels(db)
const rebuilt = await dump()
check(replayed === items, `the rebuild replays every stored item (${replayed} of ${items})`)
check(differences(incremental, rebuilt).length === 0, 'the models a rebuild makes from sync_item equal the models the intake built item by item', differences(incremental, rebuilt).join())
check(Object.entries(incremental).every(([k, rows]) => rows.length === rebuilt[k]!.length), `the row counts of all ${names.length} model tables are the same`, names.map((n, i) => `${n} ${incremental[String(i)]!.length}/${rebuilt[String(i)]!.length}`).join(' '))

// Existing data is carried over: a database that had items before the models existed has no model rows and no version row.
for (const table of MODEL_TABLES) await db.delete(table)
await db.delete(readModelState)
const carried = await ensureModels(db)
check(carried === items && differences(incremental, await dump()).length === 0, 'with the models empty and unversioned, ensureModels rebuilds them from the stored items (what the migration step does)', String(carried))
check((await ensureModels(db)) === null, 'a second ensureModels finds the models current and does nothing')

await pool.end()
process.exit(fails > 0 ? 1 : 0)
