// Unit check of the bounds on the tree of workspaces: reading (server/lib/workspaces.ts `resolve`, `listWorkspaces`) does work
// proportional to the data however the rows are chained, and the fold (server/lib/models/registry.ts) stores at most
// MAX_WORKSPACE_ROWS workspaces and tombstones and no parent that would make a chain longer than MAX_WORKSPACE_CHAIN. Run as
// `npx tsx tests/workspace-limits-unit.ts` (DATABASE_URL set); the database parts run in a transaction that is rolled back;
// one PASS/FAIL line per assertion.
import { createDb } from '../server/lib/db'
import { MAX_WORKSPACE_CHAIN, MAX_WORKSPACE_ROWS } from '../server/lib/constants'
import { applyItems } from '../server/lib/models/apply'
import type { ModelItem } from '../server/lib/models/util'
import { listWorkspaces, resolve } from '../server/lib/workspaces'
import { indexOf } from '../server/lib/sync'
import { registryWorkspace, registryWorkspaceDeleted, syncItem } from '../server/db/schema'
import { sql } from 'drizzle-orm'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const timed = <T>(fn: () => T): [T, number] => {
  const start = performance.now()
  const out = fn()
  return [out, performance.now() - start]
}

// ---- reading: a long chain, a deep chain of tombstones, a cycle ----
{
  const N = 20_000
  const chain = Array.from({ length: N }, (_, i) => ({ id: `w${i}`, parent: i === 0 ? null : `w${i - 1}`, parentAt: 1000 + i }))
  const [tree, ms] = timed(() => resolve(chain, []))
  const [ids, msIds] = timed(() => tree.idsWithin('w0'))
  check(ms < 1500 && msIds < 3000, `a chain of ${N} workspaces is resolved in linear time`, `${ms.toFixed(0)} ms, ${msIds.toFixed(0)} ms`)
  check(tree.within(`w${MAX_WORKSPACE_CHAIN - 1}`, 'w0') && !tree.within(`w${MAX_WORKSPACE_CHAIN}`, 'w0'), `the chain is used up to ${MAX_WORKSPACE_CHAIN} workspaces and no further`)
  check(ids.length === MAX_WORKSPACE_CHAIN, 'the workspaces within the top one are those of the bounded chain', String(ids.length))

  const small = resolve([{ id: 'A', parent: null, parentAt: 1 }, { id: 'B', parent: 'A', parentAt: 2 }, { id: 'C', parent: 'B', parentAt: 3 }], [])
  check(small.within('C', 'A') && small.effective('C') === 'C', 'a tree of ordinary depth is unchanged')

  const cycle = resolve([{ id: 'A', parent: 'B', parentAt: 1 }, { id: 'B', parent: 'C', parentAt: 2 }, { id: 'C', parent: 'A', parentAt: 3 }, { id: 'S', parent: 'S', parentAt: 4 }], [])
  check(cycle.within('A', 'C') && !cycle.within('C', 'A') && cycle.effective('S') === 'S', 'a cycle and a self-parent still leave the later edge out')

  // Many branches under one root, the width a person can make.
  const wide = [{ id: 'root', parent: null as string | null, parentAt: 1 }, ...Array.from({ length: 5000 }, (_, i) => ({ id: `c${i}`, parent: 'root', parentAt: 2 + i }))]
  const [, msWide] = timed(() => resolve(wide, []).idsWithin('root'))
  check(msWide < 1500, 'a wide tree is resolved in linear time', `${msWide.toFixed(0)} ms`)

  // A chain of tombstones as long as the rows allow.
  const dead = Array.from({ length: 5000 }, (_, i) => ({ id: `d${i}`, movedTo: i === 4999 ? null : `d${i + 1}`, deletedAt: 1000 + i }))
  const [deadTree, msDead] = timed(() => resolve([{ id: 'live', parent: 'd0', parentAt: 1 }], dead))
  check(msDead < 1500 && deadTree.effective('d0') === null, 'a chain of tombstones is resolved in linear time', `${msDead.toFixed(0)} ms`)
}

const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)
class Rollback extends Error {}
const inRollback = async (fn: (tx: any) => Promise<void>) => {
  try {
    await db.transaction(async (tx) => {
      await fn(tx)
      throw new Rollback()
    })
  } catch (error) {
    if (!(error instanceof Rollback)) throw error
  }
}
let counter = 0
const put = async (tx: any, kind: string, payload: Record<string, unknown>): Promise<ModelItem> => {
  const number = ++counter
  const body = { kind, at: '2026-12-20T10:00:00Z', ...payload }
  const ix = indexOf('registry', { number, sha256: 'a'.repeat(64), payload: body })
  const [row] = await tx.insert(syncItem).values({ deviceId: 'dev-wl', userId: 'user-of-dev-wl', stream: 'registry', number, sha256: 'a'.repeat(64), kind: ix.kind, subject: ix.subject, object: ix.object, payload: body }).returning()
  return row as ModelItem
}
const bulk = (table: 'registry_workspace' | 'registry_workspace_deleted', count: number, withParent: boolean) =>
  table === 'registry_workspace'
    ? sql`insert into registry_workspace (workspace_id, name, name_at, name_item, parent_id, parent_at, parent_item, created_item, created_at)
          select 'bulk-' || g, 'n', timestamp '2026-01-01', 1, ${withParent ? sql`case when g = 1 then null else 'bulk-' || (g - 1) end` : sql`null`}, timestamp '2026-01-01', 1, 1, timestamp '2026-01-01' from generate_series(1, ${count}) g`
    : sql`insert into registry_workspace_deleted (workspace_id, deleted_at, deleted_item) select 'bulk-' || g, now(), 1 from generate_series(1, ${count}) g`

try {
  // ---- the fold: the number of workspaces and tombstones ----
  await inRollback(async (tx) => {
    await tx.execute(bulk('registry_workspace', MAX_WORKSPACE_ROWS, false))
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'one-too-many', name: 'Too many', parent_id: null })])
    const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(registryWorkspace)
    check(n === MAX_WORKSPACE_ROWS, `a workspace beyond ${MAX_WORKSPACE_ROWS} is not stored`, String(n))
    await applyItems(tx, [await put(tx, 'workspace_renamed', { workspace_id: 'bulk-7', name: 'Renamed' })])
    const [renamed] = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'bulk-7'`)
    check(renamed?.name === 'Renamed', 'a workspace that is stored is still changed when the table is full')
  })
  await inRollback(async (tx) => {
    await tx.execute(bulk('registry_workspace_deleted', MAX_WORKSPACE_ROWS, false))
    await applyItems(tx, [await put(tx, 'workspace_deleted', { workspace_id: 'one-too-many', moved_to: null })])
    const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(registryWorkspaceDeleted)
    check(n === MAX_WORKSPACE_ROWS, `a tombstone beyond ${MAX_WORKSPACE_ROWS} is not stored`, String(n))
  })
  // ---- the fold: the depth of the chain of parents ----
  await inRollback(async (tx) => {
    await tx.execute(bulk('registry_workspace', MAX_WORKSPACE_CHAIN, true))
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'too-deep', name: 'Too deep', parent_id: `bulk-${MAX_WORKSPACE_CHAIN}` })])
    const [deep] = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'too-deep'`)
    check(!!deep && deep.parentId === null, `a parent that would make the chain longer than ${MAX_WORKSPACE_CHAIN} is not stored`, JSON.stringify(deep?.parentId))
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'fits', name: 'Fits', parent_id: `bulk-${MAX_WORKSPACE_CHAIN - 1}` })])
    const [fits] = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'fits'`)
    check(fits?.parentId === `bulk-${MAX_WORKSPACE_CHAIN - 1}`, 'a parent that fits is stored')
    // A stored cycle does not make the check run on.
    await tx.execute(sql`update registry_workspace set parent_id = 'bulk-3' where workspace_id = 'bulk-1'`)
    await applyItems(tx, [await put(tx, 'workspace_moved', { workspace_id: 'fits', parent_id: 'bulk-2' })])
    const [moved] = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'fits'`)
    check(moved?.parentId === null, 'a parent whose chain is a cycle is not stored either')
  })
  // ---- the list of the page, with the data of the audit's case ----
  await inRollback(async (tx) => {
    await tx.execute(bulk('registry_workspace', 5000, true))
    const started = performance.now()
    const out = await listWorkspaces(tx)
    const ms = performance.now() - started
    check(ms < 5000 && out.items.length === 5000 && out.items.every((i) => i.path.length <= MAX_WORKSPACE_CHAIN), 'the list of 5000 workspaces in one long chain is built in bounded time, with bounded paths', `${ms.toFixed(0)} ms, ${out.items.length} items, longest ${Math.max(...out.items.map((i) => i.path.length))}`)
  })
} finally {
  await pool.end()
}
process.exit(fails ? 1 : 0)
