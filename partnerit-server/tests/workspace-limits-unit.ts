// Unit check of the bounds on the tree of workspaces: reading (server/lib/workspaces.ts `resolve`, `listWorkspaces`) does work
// proportional to the data however the rows are chained, and the fold (server/lib/models/registry.ts) stores at most
// MAX_WORKSPACE_ROWS workspaces and tombstones and no parent that would make a chain longer than MAX_WORKSPACE_CHAIN. Run as
// `npx tsx tests/workspace-limits-unit.ts` (DATABASE_URL set); the database parts run in a transaction that is rolled back;
// one PASS/FAIL line per assertion.
import { createDb } from '../server/lib/db'
import { MAX_WORKSPACE_CHAIN, MAX_WORKSPACE_ROWS, MAX_WORKSPACES_PER_USER } from '../server/lib/constants'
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
const put = async (tx: any, kind: string, payload: Record<string, unknown>, userId = 'user-of-dev-wl'): Promise<ModelItem> => {
  const number = ++counter
  const body = { kind, at: '2026-12-20T10:00:00Z', ...payload }
  const ix = indexOf('registry', { number, sha256: 'a'.repeat(64), payload: body })
  const [row] = await tx.insert(syncItem).values({ deviceId: 'dev-wl', userId, stream: 'registry', number, sha256: 'a'.repeat(64), kind: ix.kind, subject: ix.subject, object: ix.object, payload: body }).returning()
  return row as ModelItem
}
const bulk = (table: 'registry_workspace' | 'registry_workspace_deleted', count: number, withParent: boolean, owner: string | null = null) =>
  table === 'registry_workspace'
    ? sql`insert into registry_workspace (workspace_id, name, name_at, name_item, parent_id, parent_at, parent_item, created_item, created_at, owner_user_id, owner_item)
          select 'bulk-' || g, 'n', timestamp '2026-01-01', 1, ${withParent ? sql`case when g = 1 then null else 'bulk-' || (g - 1) end` : sql`null`}, timestamp '2026-01-01', 1, 1, timestamp '2026-01-01', ${owner}, 1 from generate_series(1, ${count}) g`
    : sql`insert into registry_workspace_deleted (workspace_id, deleted_at, deleted_item, deleted_user_id) select 'bulk-' || g, now(), 1, ${owner} from generate_series(1, ${count}) g`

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
  // ---- the fold: one user cannot use up the room of the others, and deleted workspaces are not counted ----
  await inRollback(async (tx) => {
    await tx.execute(bulk('registry_workspace', MAX_WORKSPACES_PER_USER, false, 'user-of-dev-wl'))
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'mine-too-many', name: 'Mine' })])
    const mine = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'mine-too-many'`)
    check(mine.length === 0, `a user's workspace beyond ${MAX_WORKSPACES_PER_USER} of their own is not stored`)
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'theirs', name: 'Theirs' }, 'user-of-other')])
    const theirs = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'theirs'`)
    check(theirs.length === 1, 'another user can still create a workspace')
    await applyItems(tx, [await put(tx, 'workspace_deleted', { workspace_id: 'bulk-1', moved_to: null })])
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'mine-again', name: 'Mine again' })])
    const again = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'mine-again'`)
    check(again.length === 1, 'deleting a workspace frees room for the user')
  })
  await inRollback(async (tx) => {
    await tx.execute(bulk('registry_workspace_deleted', MAX_WORKSPACES_PER_USER, false, 'user-of-dev-wl'))
    await applyItems(tx, [await put(tx, 'workspace_deleted', { workspace_id: 'made-up', moved_to: null })])
    check((await tx.select().from(registryWorkspaceDeleted).where(sql`workspace_id = 'made-up'`)).length === 0, `a user's tombstones for workspaces nobody stored stop at ${MAX_WORKSPACES_PER_USER}`)
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'real', name: 'Real' }, 'user-of-other')])
    await applyItems(tx, [await put(tx, 'workspace_deleted', { workspace_id: 'real', moved_to: null })])
    check((await tx.select().from(registryWorkspaceDeleted).where(sql`workspace_id = 'real'`)).length === 1, 'the deletion of a workspace that is stored always counts')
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
    check(moved?.parentId === 'bulk-2', 'a parent whose chain comes round in a cycle is stored as written (the chain ends where it comes round)', JSON.stringify(moved?.parentId))
    await applyItems(tx, [await put(tx, 'workspace_created', { workspace_id: 'under-cycle', name: 'Under a cycle', parent_id: 'bulk-3' })])
    const [under] = await tx.select().from(registryWorkspace).where(sql`workspace_id = 'under-cycle'`)
    check(under?.parentId === 'bulk-3', 'a new workspace under a workspace of a cycle keeps its parent', JSON.stringify(under?.parentId))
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
