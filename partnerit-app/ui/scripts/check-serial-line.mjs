// The settings of a serial line (src/serial-line.ts): the page writes the line as the core reads it.
// Needs a Node that runs TypeScript files (22.18 or later).
import { accountOf, emptySerial, groupCommand, lineText, serialDraft, validBaud } from '../src/serial-line.ts'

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

same([serialDraft('p', '9600 8N1').readyLines, serialDraft('p', '9600 8N1', false).readyLines, serialDraft('p', null, null).readyLines], [true, false, true], 'the recorded ready lines')

if (failed) process.exit(1)
console.log('serial lines OK')
