// Runs the cases of tests/fixtures/audit-derive.json through the page's outcome and summary rules (src/audit-rules.ts).
// The window's Rust code (src-tauri/src/audit_view.rs: `outcome_of`, `summary_of`) runs the same cases in its own test, so
// the badge and the filter of the Audit view cannot disagree unnoticed. Needs a Node that runs TypeScript files
// (Node 22.18 or later).
import { readFileSync } from 'node:fs'
import { outcomeOf, summaryOf } from '../src/audit-rules.ts'

const cases = JSON.parse(readFileSync(new URL('../../tests/fixtures/audit-derive.json', import.meta.url), 'utf8'))
let failed = 0
for (const c of cases) {
  const record = { kind: c.kind, data: c.data }
  const got = { outcome: outcomeOf(record), summary: summaryOf(record) }
  if (got.outcome !== c.outcome || got.summary !== c.summary) {
    failed++
    console.error(`FAIL: ${c.name}: expected ${JSON.stringify({ outcome: c.outcome, summary: c.summary })}, got ${JSON.stringify(got)}`)
  }
}
if (cases.length < 20) {
  failed++
  console.error(`FAIL: only ${cases.length} cases were read`)
}
if (failed) process.exit(1)
console.log(`audit rules: ${cases.length} cases agree with the fixture`)
