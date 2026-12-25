// Turns the JSON object that one self-test run printed into PASS:/FAIL: lines, one per assertion.
// Usage: node report.mjs <case> <file with the run's stdout> <exit code of the run>
// Exit code 0 only when the run ended with 0, printed a report, every step passed and nothing was left behind.
import { readFileSync } from 'node:fs'

const [name, file, exitCode] = process.argv.slice(2)
let failed = false
const line = (ok, text, detail) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${name}: ${text}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) failed = true
}

let report
try {
  const text = readFileSync(file, 'utf8').trim().split('\n').filter((l) => l.startsWith('{')).pop()
  report = JSON.parse(text)
} catch {
  line(false, 'the run printed a report', `exit code ${exitCode}; the output is in ${file}`)
  process.exit(1)
}

// Not an assertion: the features of the WebView the page ran in, as the page detected them (ui/src/features.ts).
if (report.features && typeof report.features === 'object') {
  const all = Object.entries(report.features)
  const yes = all.filter(([, v]) => v).map(([k]) => k)
  const no = all.filter(([, v]) => !v).map(([k]) => k)
  console.log(`# ${name}: webview features: yes ${yes.join(' ') || '-'}; no ${no.join(' ') || '-'}`)
}

for (const step of report.steps ?? []) {
  line(step.ok, step.name, step.detail)
  // Not an assertion: a question that did not fit, so the button first showed the rest of it (ui/src/selftest-press.ts).
  const rest = /the rest was shown first: .*/.exec(step.ok ? step.detail ?? '' : '')
  if (rest) console.log(`# ${name}: ${rest[0]}`)
}
if (report.failure) line(false, 'the run finished in time', report.failure)
const cleanup = report.cleanup ?? {}
line(cleanup.core_processes === 0 && cleanup.socket_present === false, 'no core process and no socket left after the run', JSON.stringify(cleanup))
if ('ssh_processes' in cleanup) {
  line(cleanup.ssh_processes === 0 && cleanup.askpass_socket_present === false, 'no ssh process and no password socket left after the run', JSON.stringify(cleanup))
}
// The agents are children of the core, which the window's close ends; e2e-window.sh checks with pgrep that no stand-in is left.
line(Number(exitCode) === 0 && report.ok === true, 'the run ended with exit code 0', `exit code ${exitCode}`)
process.exit(failed ? 1 : 0)
