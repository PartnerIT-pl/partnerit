// Unit check that one stored item the read models cannot hold never stops the others (server/lib/models/rebuild.ts
// `foldIsolated`, `applyToModels`, `rebuildModelsReport`, `ensureModelsReport`), and that numbers and times beyond what the
// columns hold are brought in range at the entrance (server/lib/models/util.ts `int4`, `when`). An item the database refuses
// is made by a check constraint that exists only inside the rolled-back transaction. Every run happens in a transaction
// that is rolled back. Run as `npx tsx tests/isolation-unit.ts` (DATABASE_URL set); one PASS/FAIL line per assertion.
import { eq, inArray, sql } from 'drizzle-orm'
import { createDb } from '../server/lib/db'
import { applyToModels, ensureModelsReport, foldIsolated, rebuildModelsReport } from '../server/lib/models/rebuild'
import type { ModelItem } from '../server/lib/models/util'
import { int4, when } from '../server/lib/models/util'
import { auditRecord, beadsIssue, incident, kbNote, readModelState, registrySystem, syncItem } from '../server/db/schema'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail.slice(0, 400)})` : ''}`)
  if (!ok) fails++
}
const url = process.env.DATABASE_URL?.trim()
if (!url) throw new Error('DATABASE_URL is not set')
const { db, pool } = createDb(url)

const SYSTEM = 'f1500000-0000-4000-8000-000000000001'
const HOST = 'f1500000-0000-4000-8000-0000000000a1'
let n = 0
class Rollback extends Error {}

async function put(tx: any, device: string, stream: string, kind: string, subject: string, payload: Record<string, unknown>): Promise<ModelItem> {
  const number = ++n
  const [row] = await tx.insert(syncItem).values({ deviceId: device, userId: `user-of-${device}`, stream, number, sha256: 'd'.repeat(64), kind, subject, payload: { kind, ...payload } }).returning()
  return row as ModelItem
}
const note = (id: string, text: string, extra: Record<string, unknown> = {}) => ({
  seq: 1, at: '2026-12-12T10:00:00Z', system_id: SYSTEM, document_id: `host:${HOST}`,
  note: { id, document_id: `host:${HOST}`, kind: 'observation', text, basis: 'looked', author: 'claude:conv-1', created_at: '2026-12-12T10:00:00Z', refs: [], revision: 0, ...extra },
})
const noteIds = async (tx: any) => (await tx.select({ id: kbNote.noteId }).from(kbNote)).map((r: { id: string }) => r.id).sort()

try {
  // The helpers: a number beyond `integer` is held at its end, a time outside the years the models keep is no time.
  check(int4(3_000_000_000) === 2147483647 && int4(-3_000_000_000) === -2147483648 && int4(7) === 7 && int4(1.5) === null && int4('7') === null, 'int4 holds a number at the ends of the column and refuses what is no whole number')
  check(when('0000-01-01T00:00:00Z') === null && when('-000001-01-01T00:00:00Z') === null && when('+012000-01-01T00:00:00Z') === null && when('1969-12-31T23:59:59Z') === null, 'a time before 1970 or after the year 9999 is no time')
  check(when('2026-12-12T10:00:00Z')?.toISOString() === '2026-12-12T10:00:00.000Z' && when('1970-01-01T00:00:00Z')?.getTime() === 0, 'an ordinary time and the epoch are kept')

  await db.transaction(async (tx) => {
    // ---- numbers and dates beyond the columns, at intake ----
    const big = await put(tx, 'dev-big', 'kb', 'note_added', SYSTEM, note('f1500000-0000-4000-8000-0000000000b1', 'huge revision', { revision: 3_000_000_000, edited_at: '+012000-01-01T00:00:00Z' }))
    const nextNote = await put(tx, 'dev-big', 'kb', 'note_added', SYSTEM, note('f1500000-0000-4000-8000-0000000000b2', 'ordinary'))
    const renamed = await put(tx, 'dev-big', 'registry', 'system_created', SYSTEM, { at: '0000-01-01T00:00:00Z', system_id: SYSTEM, name: 'Dated at year zero', prefix: 'yz', area: null, created_by: 'ann' })
    const incidentItem = await put(tx, 'dev-big', 'incidents', 'incident', 'inc-iso-1', { v: 1, incident_id: 'inc-iso-1', occurrences: 3_000_000_000, detected_at: '-000001-01-01T00:00:00Z', who: { user: 'u' }, where: {}, rule: 'r' })
    const issue = await put(tx, 'dev-big', 'beads', 'event', `system:${SYSTEM}`, { database_id: `system:${SYSTEM}`, seq: 1, ts: '2026-12-12T10:00:00Z', op: 'create', issue_id: 'iso-1', record: { issue: { title: 'huge priority', priority: 3_000_000_000 } } })
    const audit = await put(tx, 'dev-big', 'audit', 'x', 'a', { kind: 'x', ts: '2026-12-12T10:00:00Z' })
    await tx.update(syncItem).set({ object: '9'.repeat(40) }).where(eq(syncItem.id, audit.id))
    audit.object = '9'.repeat(40)
    const batch = [big, nextNote, renamed, incidentItem, issue, audit]
    await applyToModels(tx as never, batch)
    check((await noteIds(tx)).length === 2, 'both notes are folded, the one with a revision beyond the column too')
    const [hugeNote] = await tx.select().from(kbNote).where(eq(kbNote.noteId, 'f1500000-0000-4000-8000-0000000000b1'))
    check(hugeNote?.revision === 2147483647 && hugeNote.editedAt === null, 'its revision is held at the end of the column and its time of year 12000 is no time', JSON.stringify([hugeNote?.revision, hugeNote?.editedAt]))
    const [sys] = await tx.select().from(registrySystem).where(eq(registrySystem.systemId, SYSTEM))
    check(!!sys && sys.createdAt.getTime() > 1_000_000_000_000, 'a system dated at year zero is folded with the time it was received', String(sys?.createdAt))
    const [inc] = await tx.select().from(incident).where(eq(incident.incidentId, 'inc-iso-1'))
    check(inc?.occurrences === 2147483647 && inc.detectedAt === null, 'an incident with occurrences beyond the column is folded, held at its end')
    const [beads] = await tx.select().from(beadsIssue).where(eq(beadsIssue.issueId, 'iso-1'))
    check(beads?.priority === 2147483647, 'an issue with a priority beyond the column is folded, held at its end')
    const [aud] = await tx.select().from(auditRecord).where(eq(auditRecord.number, audit.number))
    check(!!aud && aud.seq === null, 'an audit record whose indexed sequence is no whole number JavaScript holds is folded without it', JSON.stringify(aud))
    await tx.delete(kbNote)

    // ---- one item the database refuses ----
    await tx.execute(sql`alter table kb_note add constraint kb_note_poison check (text is distinct from 'POISON')`)
    const good1 = await put(tx, 'dev-iso', 'kb', 'note_added', SYSTEM, note('f1500000-0000-4000-8000-0000000000c1', 'first good'))
    const poison = await put(tx, 'dev-iso', 'kb', 'note_added', SYSTEM, note('f1500000-0000-4000-8000-0000000000c2', 'POISON'))
    const good2 = await put(tx, 'dev-iso', 'kb', 'note_added', SYSTEM, note('f1500000-0000-4000-8000-0000000000c3', 'second good'))
    const good3 = await put(tx, 'dev-iso', 'kb', 'note_added', SYSTEM, note('f1500000-0000-4000-8000-0000000000c4', 'third good'))
    const skipped = await foldIsolated(tx as never, [good1, poison, good2, good3])
    check(skipped === 1, 'one item of four cannot be folded: one is skipped', String(skipped))
    check((await noteIds(tx)).join() === ['f1500000-0000-4000-8000-0000000000c1', 'f1500000-0000-4000-8000-0000000000c3', 'f1500000-0000-4000-8000-0000000000c4'].join(), 'the other three are folded', (await noteIds(tx)).join())

    // The intake: the batch is folded, the bad item left out, the upload is not refused.
    await tx.delete(kbNote)
    await applyToModels(tx as never, [good1, poison, good2, good3])
    check((await noteIds(tx)).length === 3, 'at intake the three good items are folded and the bad one is left out')

    // The rebuild and the migration step.
    const errors: string[] = []
    const original = console.error
    console.error = (...args: unknown[]) => { errors.push(args.join(' ')) }
    let report
    try {
      report = await rebuildModelsReport(tx as never)
    } finally {
      console.error = original
    }
    const total = (await tx.select({ id: syncItem.id }).from(syncItem)).length
    check(report.skipped === 1 && report.replayed === total, 'a rebuild skips the item and counts it', JSON.stringify(report))
    check((await noteIds(tx)).filter((id: string) => id.includes('0000000000c')).length === 3, 'the models after the rebuild hold the three good notes')
    check(errors.length === 1 && errors[0]!.includes(`item ${poison.id}`) && !errors[0]!.includes('POISON'), 'the skipped item is logged by its id and without its content', errors.join('|'))
    await tx.delete(readModelState)
    console.error = () => {}
    let ensured
    try {
      ensured = await ensureModelsReport(tx as never)
    } finally {
      console.error = original
    }
    check(ensured !== null && ensured.skipped === 1, 'the migration step (ensureModelsReport) does not stop at it either', JSON.stringify(ensured))
    check((await tx.select().from(kbNote).where(inArray(kbNote.noteId, ['f1500000-0000-4000-8000-0000000000c2']))).length === 0, 'the refused note is not in the models')
    throw new Rollback()
  })
} catch (error) {
  if (!(error instanceof Rollback)) throw error
}
await pool.end()
process.exit(fails ? 1 : 0)
