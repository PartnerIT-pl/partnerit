// The settings of a serial line and the core's words about a port (src/serial-line.ts) against the Rust sources: the page
// writes the line as the core reads it, and it finds the group, the program and the core in the core's sentences.
// Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { accountOf, busyProgram, deniedGroup, emptySerial, groupCommand, lineText, otherCore, serialDraft, validBaud } from '../src/serial-line.ts'

let failed = 0
const same = (got, want, what) => {
  if (JSON.stringify(got) === JSON.stringify(want)) return
  failed++
  console.error(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)
}
for (const line of ['9600 8N1', '115200 7E1 rtscts', '1200 5O2 xonxoff']) same(lineText(serialDraft('/dev/ttyUSB0', line)), line, 'a line read and written again')
same(serialDraft('p', 'nonsense'), emptySerial('p'), 'what cannot be read has the defaults')
same(['49', '50', '12000000', '12000001', '9600 ', 'fast', ''].map(validBaud), [false, true, true, false, true, false, false], 'the speeds the core takes')
same([accountOf('tester@build.example.test (core-fake)'), accountOf('x')], ['tester', null], 'the account of a core')
same([groupCommand('dialout', 'tester'), groupCommand('dialout', 'te$(id)'), groupCommand(null, 'tester')], ['sudo usermod -aG dialout tester', null, null], 'the command')

// The sentences are filled in as `format!` would, from the source as it is.
const rust = (f) => readFileSync(new URL(`../../crates/${f}`, import.meta.url), 'utf8')
const sentence = (src, start, named) => {
  const m = new RegExp(`"(${start.replace(/[{}()'.]/g, '\\$&')}(?:[^"\\\\]|\\\\.)*)"`).exec(src)
  return m ? m[1].replace(/\{(\w+)\}/g, (_, n) => named[n] ?? '?') : ''
}
const serial = rust('console/src/serial.rs')
same(deniedGroup(sentence(serial, "it belongs to the group", { g: 'dialout' })), 'dialout', 'the group of a refused port')
same(busyProgram(sentence(serial, '{port} is in use by {who}', { port: 'COM3', who: 'the program minicom' })), 'minicom', 'the program that uses a port')
same(busyProgram(sentence(serial, '{port} is in use by {who}', { port: 'COM3', who: 'another program' })), null, 'a program without a name')
const theirs = 'tester@lab.example.test (core-fake)'
same(otherCore(sentence(rust('services/src/console.rs'), 'The port of this entry', { theirs, core: 'a@b (core-b)' })), theirs, 'the core of an entry')

if (failed) process.exit(1)
console.log('serial lines OK')
