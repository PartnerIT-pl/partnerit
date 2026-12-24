// Runs src/install-output.ts: whatever another computer sends during an installation, the page keeps the end of it within
// its bounds, and the work per line does not grow with the number of lines. Needs a Node that runs TypeScript (22.18+).
import { InstallOutput, MAX_CHARS, MAX_LINE, MAX_LINES } from '../src/install-output.ts'

let failed = 0
const check = (what, ok, detail = '') => {
  if (ok) return
  failed++
  console.error(`FAIL: ${what}: ${detail}`)
}
const chars = (lines) => lines.reduce((n, l) => n + l.line.length, 0)

const few = new InstallOutput()
few.add(0, 'Warning: Permanently added the key')
few.add(1, 'Reading package lists...')
check('an ordinary output is kept whole', JSON.stringify(few.shown()) === JSON.stringify([{ step: 0, line: 'Warning: Permanently added the key' }, { step: 1, line: 'Reading package lists...' }]) && few.dropped === 0, JSON.stringify(few.shown()))

const many = new InstallOutput()
const t0 = performance.now()
for (let i = 0; i < 1_000_000; i++) many.add(1, `line ${i}`)
const ms = performance.now() - t0
check('of many lines the last are kept', many.shown().length === MAX_LINES && many.shown().at(-1).line === 'line 999999' && many.dropped === 1_000_000 - MAX_LINES, `${many.shown().length} lines, ${many.dropped} dropped`)
check('a million lines take a moment', ms < 3000, `${ms.toFixed(0)} ms`)

const long = new InstallOutput()
long.add(1, 'x'.repeat(5_000_000))
check('a long line is cut', long.shown()[0].line.length === MAX_LINE + 1, `${long.shown()[0].line.length}`)
for (let i = 0; i < 1500; i++) long.add(1, 'y'.repeat(MAX_LINE))
check('the whole stays within its bound', chars(long.shown()) <= MAX_CHARS && long.shown().length > 0, `${chars(long.shown())}`)

if (failed) process.exit(1)
console.log('install output OK')
