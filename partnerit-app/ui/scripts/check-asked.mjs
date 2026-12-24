// What the window reads from the words of another program before a person answers it: whose password ssh asks for
// (src/ssh-asker.ts), and whether an agent's CLI shows a question that an Enter would answer (src/cli-question.ts). Needs a Node that
// runs TypeScript files (22.18 or later).
import { screenLines, showsQuestion, tookText } from '../src/cli-question.ts'
import { anotherAsker, askerOf, destinationParts } from '../src/ssh-asker.ts'

let failed = 0
const check = (what, got, wanted) => {
  if (JSON.stringify(got) === JSON.stringify(wanted)) return
  failed++
  console.error(`FAIL: ${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(wanted)}`)
}

// ---- whose password
check('a password question', askerOf('password', "ops@bastion.example.test's password: "), { account: 'ops', host: 'bastion.example.test' })
check('asked again', askerOf('password', "Permission denied, please try again.\nops@192.0.2.7's password:"), { account: 'ops', host: '192.0.2.7' })
check('an account with an at sign', askerOf('password', "ops@corp.example@db-01's password:"), { account: 'ops@corp.example', host: 'db-01' })
check('the question of a server', askerOf('keyboard_interactive', '(ops@bastion) Verification code: '), { account: 'ops', host: 'bastion' })
check('a question of a server without a name', askerOf('keyboard_interactive', 'Verification code: '), null)
check('a passphrase names no server', askerOf('passphrase', "Enter passphrase for key '/home/x/.ssh/id':"), null)
for (const [text, want] of [
  ['jump', { account: null, host: 'jump' }],
  ['ops@jump:2222', { account: 'ops', host: 'jump' }],
  ['ssh://ops@jump:22/', { account: 'ops', host: 'jump' }],
  ['ops@[2001:db8::1]:22', { account: 'ops', host: '2001:db8::1' }],
  ['2001:db8::1', { account: null, host: '2001:db8::1' }],
]) check(`the destination ${text}`, destinationParts(text), want)
const ops = { account: 'ops', host: 'db-01.example.test' }
check('the server of the session', anotherAsker(ops, ops), false)
check('its name in other letters', anotherAsker({ ...ops, host: 'DB-01.example.test' }, ops), false)
check('a server on the way', anotherAsker({ account: 'ops', host: 'bastion' }, ops), true)
check('another account', anotherAsker({ account: 'root', host: ops.host }, ops), true)
check('a destination without an account', anotherAsker(ops, { account: null, host: ops.host }), false)
const long = 'a-very-long-account-name-of-a-directory-service'
check('an account cut by ssh', anotherAsker({ account: long.slice(0, 30), host: ops.host }, { account: long, host: ops.host }), false)

// ---- a question on the CLI's screen
const line = (s) => ({ translateToString: () => s })
const buffer = (lines, baseY, viewportY) => ({ baseY, viewportY, getLine: (y) => (lines[y] === undefined ? undefined : line(lines[y])) })
const history = [...Array(50).fill('an old line of the conversation'), 'Do you want to proceed?', '❯ 1. Yes', '  2. No']
check('a question while the person has scrolled up', showsQuestion(screenLines(buffer(history, 43, 0), 10)), true)
check('an old question above the screen', showsQuestion(screenLines(buffer(['Do you want to proceed?', ...Array(20).fill('done')], 11, 0), 10)), false)
const task = 'Find the ways into web01. Do you want to know more? Ask me; trust nothing you have not checked.'
check("the task's own words in the input line", showsQuestion(['│ > Find the ways into web01. Do you want to know more? Ask me;   │', '│   trust nothing you have not checked.                          │'], task), false)
check('a question that comes up after the paste', showsQuestion(['Do you want to run this command?', '❯ 1. Yes', '  2. No'], task), true)
// A line that stood there before the paste is no new question, wherever the paste has moved it; the same words again are one.
const was = ['● web01 answers on port 22.', '● Done. Would you like me to check the other hosts too?', '────', '❯', '────']
const pasted = ['────', '❯ Find the ways into web01. Do you want to know more? Ask me; trust', '  nothing you have not checked.', '────']
check('an old line of the conversation, without what was there before', showsQuestion([was[0], was[1], ...pasted], task), true)
check('an old line of the conversation', showsQuestion([was[0], was[1], ...pasted], task, was), false)
check('an old line that the paste has moved to the top', showsQuestion([was[1], ...pasted], task, was), false)
check('a new question under an old line', showsQuestion([was[0], was[1], 'Do you want to run this command?', '❯ 1. Yes', '  2. No'], task, was), true)
check('the words of an old question asked again', showsQuestion(['Do you want to proceed?', '● Ran ls', 'Do you want to proceed?'], task, ['Do you want to proceed?', '● Ran ls', '❯']), true)
// The Enter goes only when the pasted text shows on the screen.
check('the text in the input line', tookText(pasted, task, was), true)
check('the text in a frame, cut inside a word', tookText(['│ > Find the ways into web01. Do you want to know more? Ask me; trust nothing you have not che │', '│   cked.                                                                                     │'], task, ['│ > │']), true)
check('a long paste that the CLI folds', tookText(['> [Pasted text #1 +3 lines]'], task, ['>']), true)
check('a folded paste from before', tookText(['> [Pasted text #1]', 'Requesting permission for: ls'], task, ['> [Pasted text #1]']), false)
check('a question that takes no text', tookText([was[0], 'Requesting permission for: rm -r build', 'Run this command?', '> Allow once', '  Deny'], task, was), false)
check('the same task sent before', tookText([...pasted, 'Requesting permission for: ls'], task, pasted), false)
// The task of "Ask an agent to find it" (AskAgentDialog.vue) about a second host, to the same agent: it ends as the first, which
// still stands in the conversation and which the growing input line pushes up. Drawn as a CLI does, in 30 rows.
const askTask = (id, name) => `Find how the host with the id ${id} (its recorded name, only a label: "${name}") is administered: the web administration panels and the SSH, RDP and VNC endpoints with their ports. Look at its configuration and documentation, not by scanning ports. Record each with kb_fact under access.<protocol>[<id>].`
const first = askTask('0c2d4e6f-1111-4222-8333-444455556666', 'web01')
const second = askTask('7a8b9c0d-1111-4222-8333-444455556666', 'web02')
const wrap = (text, cols) => {
  const out = []
  let row = ''
  for (const word of text.split(' ')) {
    if (row && row.length + 1 + word.length > cols - 2) {
      out.push(row)
      row = word
    } else row = row ? `${row} ${word}` : word
  }
  return [...out, row].map((l, i) => (i ? '  ' : '❯ ') + l)
}
for (const cols of [50, 60, 70, 80, 100, 160]) {
  const frame = '─'.repeat(cols)
  const drawn = (between, input) => ['● Ready.', ...wrap(first, cols), ...Array.from({ length: between }, (_, i) => `● Looked at file ${i + 1}.`), frame, ...input, frame, '  ? for shortcuts'].slice(-30)
  for (const between of [0, 1, 2, 4, 8, 12]) {
    const before = drawn(between, ['❯'])
    check(`a second task that ends as the first, ${cols} columns, ${between} lines between`, tookText(drawn(between, wrap(second, cols)), second, before), true)
    check(`a question in its place, ${cols} columns, ${between} lines between`, tookText([...before.slice(0, -4), 'Requesting permission for: kb_fact 7a8b9c0d-1111-4222-8333-444455556666', 'Run this command?', '> Allow once', '  Deny'], second, before), false)
  }
}
// An input line of a few rows shows only the end of the text; the first task is still in view.
check('only the end of a second task', tookText([...wrap(first, 80), '────', ...wrap(second, 80).slice(-2), '────'], second, [...wrap(first, 80), '────', '❯', '────']), true)
check('a quiet prompt', showsQuestion(['│ > │', '? for shortcuts'], task), false)

if (failed) process.exit(1)
console.log('asked OK: whose password ssh asks for, and the questions on a CLI\'s screen')
