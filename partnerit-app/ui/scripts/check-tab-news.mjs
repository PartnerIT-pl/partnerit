// Runs the rules of the marks that say what goes on in a tab (src/tab-news-rules.ts): what is new output and what is only drawn
// again, when an agent has finished an answer nobody has seen; and what is left of the titles the agents' CLIs write
// (src/session-title.ts), which say their state too. Needs a Node that runs TypeScript files (22.18 or later).
import { agentTitleText, cleanProgramTitle, rawProgramTitle } from '../src/session-title.ts'
import { isFinished, isNew, lastRow, minutesSince, scrolledBy } from '../src/tab-news-rules.ts'

let failed = 0
let ran = 0
const is = (what, got, wanted) => {
  ran++
  if (JSON.stringify(got) === JSON.stringify(wanted)) return
  failed++
  console.log(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(wanted)}`)
}

const screen = (history, rows) => {
  const all = [...history, ...rows]
  return { baseY: history.length, length: all.length, getLine: (y) => (all[y] === undefined ? undefined : { translateToString: () => all[y] }) }
}
is('the last text on the screen', lastRow(screen(['old'], ['a', '$ ls', '', ' '])), 1)
is('an empty screen after a history', lastRow(screen(['old', 'older'], ['', ''])), -1)

is('a line below', isNew({ last: 5, from: 4, scrolled: 0 }), true)
is('the same rows drawn again', isNew({ last: 4, from: 4, scrolled: 0 }), false)
is('a screen cleared and drawn shorter', isNew({ last: 2, from: 9, scrolled: 0 }), false)
is('a full screen that scrolled by one line', isNew({ last: 23, from: 23, scrolled: 1 }), true)
is('text that only moved up', isNew({ last: 20, from: 23, scrolled: 3 }), false)

is('not scrolled', scrolledBy({ baseY: 100 }, { baseY: 100, line: 99 }), 0)
is('scrolled by five', scrolledBy({ baseY: 100 }, { baseY: 105, line: 99 }), 5)
is('scrolled by five in a full history', scrolledBy({ baseY: 10000 }, { baseY: 10000, line: 9994 }), 5)
is('further than the history goes', scrolledBy({ baseY: 10000 }, { baseY: 10000, line: null }) === Infinity, true)
is('no history before', scrolledBy({ baseY: 0 }, { baseY: 7, line: null }), 7)
is('the history was cleared', scrolledBy({ baseY: 100 }, { baseY: 0, line: null }), null)

// ---- an agent's answer
const at = (state, since = 1) => ({ state, since })
is('worked, and is done', isFinished(at('working'), at('done', 2)), true)
is('asked, and is done', isFinished(at('needs_person'), at('done', 2)), true)
is('done all the time', isFinished(at('done'), at('done')), false)
is('another answer between two reports', isFinished(at('done', 1), at('done', 9)), true)
is('nothing known before: an old answer', isFinished(null, at('done')), false)
is('at work', isFinished(at('done'), at('working', 2)), false)

const noon = Date.parse('2026-12-28T12:00:00Z')
is('whole minutes', minutesSince(noon - 150_000, noon), 2)
is('a time as text', minutesSince('2026-12-28T10:55:00Z', noon), 65)
is('a core whose clock is ahead', minutesSince(noon + 90_000, noon), 0)
is('no time', [minutesSince(null, noon), minutesSince(undefined, noon), minutesSince('soon', noon)], [null, null, null])

// ---- the titles, as the CLIs write them (their sources are named at `withoutAgentState`)
const shown = (cli, title, known = true) => agentTitleText(cli, rawProgramTitle(title), known)
const titles = {
  claude: [
    ['✳ Claude Code', 'Claude Code'],
    ['⠂ Fix the login form', 'Fix the login form'],
    ['⠐ Working on login', 'Working on login'],
    ['✳ Thinking', 'Thinking'],
  ],
  codex: [
    ['⠋ demo-api', 'demo-api'],
    ['⠙ Fix the login | demo-api', 'Fix the login | demo-api'],
    ['Fix the login ⠹ demo-api', 'Fix the login | demo-api'],
    ['demo-api ⠸', 'demo-api'],
    ['● ⠸ demo-api', 'demo-api'],
    ['[ ! ] Action Required | Fix the login | demo-api', 'Fix the login | demo-api'],
    ['[ . ] Action Required | demo-api', 'demo-api'],
    ['Working | demo-api', 'demo-api'],
    ['demo-api | Thinking', 'demo-api'],
    ['⠙ Starting', ''],
    ['Ready', ''],
    ['⠙ Working on login | demo-api', 'Working on login | demo-api'],
    ['Ready for review | demo-api', 'Ready for review | demo-api'],
  ],
  grok: [
    ['grok', 'grok'],
    ['⠋ - Thinking - Release notes - grok', 'Release notes - grok'],
    ['⠙ - Waiting - grok', 'grok'],
    ['⠙ - Waiting for response… - Release notes - grok', 'Release notes - grok'],
    ['⚠ Action Required - ⠹ - Running: cargo test - Release notes - grok', 'Release notes - grok'],
    ['⠹ - Running tool - grok', 'grok'],
    ['⠹ - list the files… - Release notes - grok', 'Release notes - grok'],
    ['⠹ - Running 2 PreToolUse hooks… - Release notes - grok', 'Release notes - grok'],
    ['⠹ - Preparing tool call (2)… - Release notes - grok', 'Release notes - grok'],
    ['⠹ - Request timed out (504) | Retrying (2/5) - Release notes - grok', 'Release notes - grok'],
    ['⠹ - Responding - Release notes - grok-code - 12s', 'Release notes - grok-code'],
    ['Working on login - grok', 'Working on login - grok'],
    ['Thinking about names - grok', 'Thinking about names - grok'],
    ['A title of a session cut at forty letters… - grok', 'A title of a session cut at forty letters… - grok'],
  ],
  // These write no state: what they write stays.
  copilot: [
    ['GitHub Copilot', 'GitHub Copilot'],
    ['Backup job - Reading the log - GitHub Copilot', 'Backup job - Reading the log - GitHub Copilot'],
  ],
  opencode: [['OC | Working', 'OC | Working']],
  pi: [['π - Invoice numbers - demo-billing', 'π - Invoice numbers - demo-billing']],
  antigravity: [['Ready', 'Ready']],
}
for (const [cli, cases] of Object.entries(titles)) for (const [title, wanted] of cases) is(`${cli}: ${title}`, shown(cli, title), wanted)
is('codex: the same words for every frame', new Set([...'⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'].map((f) => shown('codex', `Fix the login ${f} demo-api`))).size, 1)
is('codex: blinking', shown('codex', '[ ! ] Action Required | x'), shown('codex', '[ . ] Action Required | x'))
is('grok: blinking', shown('grok', '⚠ Action Required - ⠋ - Waiting - x - grok'), shown('grok', '⠙ - Waiting - x - grok'))
is('without a state of ours the words stay', shown('codex', '[ ! ] Action Required | demo-api', false), '[ ! ] Action Required | demo-api')
is('a state at the end of a long title goes whole', shown('codex', `${'x'.repeat(75)} | Working`), 'x'.repeat(75))
is('a plain terminal keeps its words', cleanProgramTitle('Working | demo-api'), 'Working | demo-api')

if (failed) process.exit(1)
console.log(`what goes on in a tab, and the agents' titles OK: ${ran} cases`)
