// Unit checks of the workspace tree (server/lib/workspaces.ts `resolve`) that need no database: the cases of the conflicts
// and of the one function that reads the tree (sections 3.3 and 3.4 of the design), each also with its input in many orders.
// Run as `npx tsx tests/workspaces-unit.ts`; prints one PASS/FAIL line per assertion and exits 1 on a failure.
//
// The cases have the shape of the shared fixture of the application's `systems` crate
// (partnerit-app/crates/systems/tests/fixtures/workspaces.json), and this test reads that file too when it exists:
//   {"cases":[{"name", "workspaces":[{"id", "parent" (null: top level), "parent_at"}], "deleted":[{"id", "moved_to", "deleted_at"}],
//              "effective":{"<id>": "<id>"|null, ...}, "within":[{"id", "scope", "expected"}]}]}
// A workspace may also be given as `workspace_id` / `parent_id` and a within entry's answer as `within`; times are RFC 3339.
import { existsSync, readFileSync } from 'node:fs'
import { resolve, type TreeTombstone, type TreeWorkspace } from '../server/lib/workspaces'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 600)})` : ''}`)
  if (!ok) fails++
}

interface Case {
  name: string
  workspaces: Array<{ id: string; parent: string | null; parent_at: string }>
  deleted: Array<{ id: string; moved_to: string | null; deleted_at: string }>
  /** Every identifier that is listed is checked; one that is not a workspace at all must give null. */
  effective: Record<string, string | null>
  within: Array<{ id: string; scope: string; expected: boolean }>
}

const t = (minute: number) => `2026-12-16T10:${String(minute).padStart(2, '0')}:00Z`
const live = (id: string, parent: string | null, minute: number) => ({ id, parent, parent_at: t(minute) })
const gone = (id: string, movedTo: string | null, minute: number) => ({ id, moved_to: movedTo, deleted_at: t(minute) })

const cases: Case[] = [
  {
    name: 'a chain A > B > C',
    workspaces: [live('A', null, 1), live('B', 'A', 2), live('C', 'B', 3)],
    deleted: [],
    effective: { A: 'A', B: 'B', C: 'C' },
    within: [{ id: 'C', scope: 'A', expected: true }, { id: 'B', scope: 'A', expected: true }, { id: 'A', scope: 'A', expected: true }, { id: 'A', scope: 'C', expected: false }, { id: 'B', scope: 'C', expected: false }],
  },
  {
    name: 'a deleted workspace: its members appear one level up, its sub-workspaces keep their place through it',
    workspaces: [live('A', null, 1), live('B', 'A', 2), live('C', 'B', 3), live('D', null, 4)],
    deleted: [gone('B', 'A', 10)],
    // a member of B keeps the stored id B and is shown in A; C is live and stays C
    effective: { A: 'A', B: 'A', C: 'C', D: 'D' },
    within: [
      { id: 'B', scope: 'A', expected: true }, { id: 'B', scope: 'B', expected: true }, { id: 'C', scope: 'A', expected: true }, { id: 'C', scope: 'B', expected: true },
      { id: 'B', scope: 'D', expected: false }, { id: 'A', scope: 'B', expected: false },
    ],
  },
  {
    name: 'a deleted workspace whose members go to "No workspace"',
    workspaces: [live('A', null, 1), live('B', 'A', 2)],
    deleted: [gone('B', null, 10)],
    effective: { A: 'A', B: null },
    within: [{ id: 'B', scope: 'A', expected: false }, { id: 'B', scope: 'B', expected: true }],
  },
  {
    name: 'a chain of tombstones leads to the first live workspace',
    workspaces: [live('A', null, 1)],
    deleted: [gone('B', 'A', 10), gone('C', 'B', 11), gone('D', 'C', 12)],
    effective: { A: 'A', B: 'A', C: 'A', D: 'A' },
    within: [{ id: 'D', scope: 'A', expected: true }, { id: 'D', scope: 'B', expected: true }, { id: 'B', scope: 'D', expected: false }],
  },
  {
    name: 'an identifier whose creation has not arrived is "No workspace" and a scope that is unknown contains nothing',
    workspaces: [live('A', null, 1), live('B', 'GHOST', 2)],
    deleted: [],
    effective: { A: 'A', B: 'B', GHOST: null, NOTHING: null },
    within: [
      { id: 'GHOST', scope: 'A', expected: false }, { id: 'GHOST', scope: 'GHOST', expected: false }, { id: 'B', scope: 'GHOST', expected: false },
      { id: 'A', scope: 'NOTHING', expected: false }, { id: 'B', scope: 'A', expected: false },
    ],
  },
  {
    name: 'two moves that make a cycle: the latest edge of the cycle is ignored',
    workspaces: [live('A', 'B', 5), live('B', 'A', 6), live('C', null, 7)],
    deleted: [],
    effective: { A: 'A', B: 'B', C: 'C' },
    // A was put under B first; B under A later would close the cycle, so B stays at the top level
    within: [{ id: 'A', scope: 'B', expected: true }, { id: 'B', scope: 'A', expected: false }, { id: 'B', scope: 'B', expected: true }],
  },
  {
    name: 'two moves at the same time that make a cycle: the smaller id goes first, whatever the order of arrival',
    workspaces: [live('A', 'B', 5), live('B', 'A', 5)],
    deleted: [],
    effective: { A: 'A', B: 'B' },
    within: [{ id: 'A', scope: 'B', expected: true }, { id: 'B', scope: 'A', expected: false }],
  },
  {
    name: 'a workspace that is its own parent has no parent',
    workspaces: [live('A', 'A', 1), live('B', 'A', 2)],
    deleted: [],
    effective: { A: 'A', B: 'B' },
    within: [{ id: 'B', scope: 'A', expected: true }, { id: 'A', scope: 'B', expected: false }],
  },
  {
    name: 'a longer cycle of three: the latest edge is left out',
    workspaces: [live('A', 'B', 1), live('B', 'C', 2), live('C', 'A', 3)],
    deleted: [],
    effective: { A: 'A', B: 'B', C: 'C' },
    within: [{ id: 'A', scope: 'C', expected: true }, { id: 'C', scope: 'A', expected: false }, { id: 'B', scope: 'C', expected: true }],
  },
  {
    name: 'a tombstone and a live workspace may close a cycle too (the deletion moved the members under what was below it)',
    workspaces: [live('A', 'B', 20), live('B', null, 1)],
    deleted: [gone('B', 'A', 10)],
    // B was deleted into A at 10; A moved under B at 20 would close the cycle (A leads to B, which leads to A), so that edge is ignored
    effective: { A: 'A', B: 'A' },
    within: [{ id: 'B', scope: 'A', expected: true }, { id: 'A', scope: 'B', expected: false }],
  },
  {
    name: 'a rename or a move of a deleted workspace has no effect: the live row of a tombstoned identifier is ignored',
    workspaces: [live('A', null, 1), live('X', null, 2), live('B', 'X', 30)],
    deleted: [gone('B', 'A', 10)],
    effective: { A: 'A', X: 'X', B: 'A' },
    within: [{ id: 'B', scope: 'A', expected: true }, { id: 'B', scope: 'X', expected: false }],
  },
  {
    name: 'a system moved into a workspace that was deleted elsewhere appears one level up (the stored id is the deleted one)',
    workspaces: [live('A', null, 1), live('B', 'A', 2)],
    deleted: [gone('B', 'A', 12)],
    effective: { B: 'A' },
    within: [{ id: 'B', scope: 'A', expected: true }],
  },
]

/** The cases of the shared fixture of the application, when it is there: the same shape, a few spellings accepted. */
function sharedCases(): Case[] {
  const file = new URL('../../partnerit-app/crates/systems/tests/fixtures/workspaces.json', import.meta.url)
  if (!existsSync(file)) return []
  const raw = JSON.parse(readFileSync(file, 'utf8')) as { cases?: Array<Record<string, unknown>> }
  const text = (v: unknown) => (typeof v === 'string' ? v : null)
  return (raw.cases ?? []).map((c, i) => ({
    name: `shared fixture: ${text(c.name) ?? `case ${i + 1}`}`,
    workspaces: ((c.workspaces as Array<Record<string, unknown>> | undefined) ?? []).map((w) => ({ id: text(w.id ?? w.workspace_id)!, parent: text(w.parent ?? w.parent_id), parent_at: text(w.parent_at)! })),
    deleted: ((c.deleted as Array<Record<string, unknown>> | undefined) ?? c.tombstones as Array<Record<string, unknown>> | undefined ?? []).map((d) => ({ id: text(d.id ?? d.workspace_id)!, moved_to: text(d.moved_to), deleted_at: text(d.deleted_at)! })),
    effective: (c.effective as Record<string, string | null> | undefined) ?? {},
    within: ((c.within as Array<Record<string, unknown>> | undefined) ?? []).map((w) => ({ id: text(w.id)!, scope: text(w.scope)!, expected: (w.expected ?? w.within) === true })),
  }))
}

const treeOf = (c: Case, workspaces: Case['workspaces'], deleted: Case['deleted']) =>
  resolve(
    workspaces.map((w): TreeWorkspace => ({ id: w.id, parent: w.parent, parentAt: Date.parse(w.parent_at) })),
    deleted.map((d): TreeTombstone => ({ id: d.id, movedTo: d.moved_to, deletedAt: Date.parse(d.deleted_at) })),
  )

// A small seeded generator, so that a failure can be repeated.
let seed = 20261216
const random = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32)
const shuffled = <T>(list: T[]): T[] => {
  const out = [...list]
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1))
    ;[out[i], out[j]] = [out[j]!, out[i]!]
  }
  return out
}

for (const c of [...cases, ...sharedCases()]) {
  const base = treeOf(c, c.workspaces, c.deleted)
  const wrong: string[] = []
  for (const [id, expected] of Object.entries(c.effective)) if (base.effective(id) !== expected) wrong.push(`effective(${id}) = ${base.effective(id)}, expected ${expected}`)
  for (const w of c.within) if (base.within(w.id, w.scope) !== w.expected) wrong.push(`within(${w.id}, ${w.scope}) = ${base.within(w.id, w.scope)}, expected ${w.expected}`)
  check(wrong.length === 0, c.name, wrong.join('; '))
  // The same input in many orders gives the same tree: the answer of every question over every identifier.
  const ids = [...new Set([...c.workspaces.map((w) => w.id), ...c.deleted.map((d) => d.id), ...Object.keys(c.effective), 'UNKNOWN'])]
  const snapshot = (tree: ReturnType<typeof resolve>) => JSON.stringify(ids.map((id) => [id, tree.effective(id), tree.idsWithin(id), ids.filter((s) => tree.within(id, s))]))
  const expected = snapshot(base)
  let same = true
  for (let i = 0; i < 25; i++) same &&= snapshot(treeOf(c, shuffled(c.workspaces), shuffled(c.deleted))) === expected
  check(same, `${c.name}: the same in 25 other orders of the input`)
}

// idsWithin: the workspace, everything below it and the deleted ones that led into it; nothing for a scope that is not known.
{
  const tree = treeOf(cases[1]!, cases[1]!.workspaces, cases[1]!.deleted)
  check(JSON.stringify(tree.idsWithin('A')) === JSON.stringify(['A', 'B', 'C']), 'the identifiers in the scope of A are A, the deleted B and C below it', JSON.stringify(tree.idsWithin('A')))
  check(JSON.stringify(tree.idsWithin('D')) === JSON.stringify(['D']) && tree.idsWithin('NOPE').length === 0, 'a workspace without content selects itself only, an unknown scope selects nothing')
  check(tree.live('A') && !tree.live('B') && tree.known('B') && !tree.known('NOPE'), 'a deleted workspace is known but not live, an unknown one is neither')
}

process.exit(fails > 0 ? 1 : 0)
