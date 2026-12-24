// Unit check that a text the models cut is cut at whole characters (server/lib/models/util.ts `clip`): a label whose
// 100th unit is the first half of a surrogate pair no longer leaves a lone half for the `jsonb` column of the labels, so the
// batch is folded as a whole and a rebuild replays it. Runs in a transaction that is rolled back. Run as
// `npx tsx tests/text-cut-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyToModels, rebuildModelsReport } from '../server/lib/models/rebuild'
import { clip, type ModelItem } from '../server/lib/models/util'
import { beadsIssue, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)
class Rollback extends Error {}

const wellFormed = (text: string | null) => text !== null && text.isWellFormed()
const PAIR = '\u{1F600}'

try {
  // The helper: a cut never ends inside a pair, and a text with a lone half is made well formed.
  check(clip('a'.repeat(99) + PAIR, 100) === 'a'.repeat(99), 'a text cut between the halves of a pair loses the whole character', JSON.stringify(clip('a'.repeat(99) + PAIR, 100)))
  check(clip('a'.repeat(98) + PAIR + 'tail', 100) === 'a'.repeat(98) + PAIR, 'a pair that fits is kept whole')
  check(clip('abc', 100) === 'abc' && clip('', 5) === null && clip(7) === '7' && clip(PAIR.repeat(4), Infinity) === PAIR.repeat(4), 'a short text, no text, a number and an uncut text stay as they were')
  check(wellFormed(clip('x\ud83dy', 100)) && wellFormed(clip('x\ude00', 100)), 'a lone half of a pair that came in is made well formed')
  check(wellFormed(clip('a'.repeat(99) + PAIR, 100)) && wellFormed(clip('b'.repeat(199) + PAIR)), 'the default bound cuts at a whole character too')

  await db.transaction(async (tx) => {
    const labels = ['a'.repeat(99) + PAIR, 'plain']
    const [item] = await tx.insert(syncItem).values({
      deviceId: 'dev-cut', userId: 'user-of-dev-cut', stream: 'beads', number: 1, sha256: 'd'.repeat(64), kind: 'event', subject: 'system:f1600000-0000-4000-8000-000000000001',
      payload: { kind: 'event', database_id: 'system:f1600000-0000-4000-8000-000000000001', seq: 1, ts: '2026-12-12T10:00:00Z', op: 'create', issue_id: 'cut-1', record: { issue: { title: 'cut label', labels } } },
    }).returning()
    const errors: string[] = []
    const original = console.error
    console.error = (...args: unknown[]) => { errors.push(args.join(' ')) }
    let report
    try {
      await applyToModels(tx as never, [item as ModelItem])
      const [row] = await tx.select().from(beadsIssue).where(eq(beadsIssue.issueId, 'cut-1'))
      check(!!row, 'the issue with a label cut inside a pair is folded at intake', errors.join('|'))
      check(Array.isArray(row?.labels) && (row.labels as string[]).length === 2 && (row.labels as string[]).every((l) => l.isWellFormed()), 'its labels are whole characters', JSON.stringify(row?.labels))
      report = await rebuildModelsReport(tx as never)
      const [again] = await tx.select().from(beadsIssue).where(eq(beadsIssue.issueId, 'cut-1'))
      check(report.skipped === 0 && !!again, 'a rebuild replays it without skipping anything', JSON.stringify(report))
      check(errors.length === 0, 'nothing is logged as a failure', errors.join('|'))
    } finally {
      console.error = original
    }
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
await pool.end()
process.exit(fails ? 1 : 0)
