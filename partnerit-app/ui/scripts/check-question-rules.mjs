// Runs src/question-rules.ts: which question is shown next, and when
// a person counts as typing somewhere else. Needs a Node that runs TypeScript files (22.18 or later). What the page does
// with these rules is checked with real keys by scripts/preview-shots.mjs ("a question that goes away while its answer is
// typed", "the questions take turns", "a question while the person types elsewhere").
import { readdirSync, readFileSync } from 'node:fs'
import { AFTER_ENTER_MS, nextQuestion, QUEUES, stillTyping, TYPING_MS } from '../src/question-rules.ts'

let failed = 0
const check = (what, got, wanted) => {
  if (JSON.stringify(got) === JSON.stringify(wanted)) return
  failed++
  console.error(`FAIL: ${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(wanted)}`)
}

const q = (key, queue, seq, more = {}) => ({ key, queue, seq, place: 'modal', own: false, first: false, ...more })
const next = (...asked) => nextQuestion(asked)?.key ?? null

check('no question', next(), null)
check('one question', next(q('a', 'web', 1)), 'a')
check('the longest waiting of one kind', next(q('b', 'ssh', 2), q('a', 'ssh', 1)), 'a')
check('the kinds in their order', next(...[...QUEUES].reverse().map((k, i) => q(k, k, i))), 'link')
check('on the shown tab before a dialog of the same kind', next(q('a', 'ssh', 1), q('b', 'ssh', 2, { place: 3 })), 'b')
check('a question on another tab waits there', next(q('a', 'ssh', 1, { place: 'away' })), null)
check('and does not hold back the next one', next(q('a', 'ssh', 1, { place: 'away' }), q('b', 'web', 2)), 'b')
check("the Connect dialog's own question first", next(q('a', 'link', 1), q('b', 'web', 2, { first: true })), 'b')

const key = (idle, where, enter = false) => stillTyping({ idle, where, enter })
check('nothing pressed yet', stillTyping(null), false)
for (const where of ['agent', 'terminal', 'field']) {
  check(`a key just now, in a ${where}`, key(0, where), true)
  check(`a short pause, in a ${where}`, key(TYPING_MS - 1, where), true)
  check(`a long pause, in a ${where}`, key(TYPING_MS, where), false)
}
check('Enter in a form: the question is its answer', key(0, 'field', true), false)
check('Enter in a terminal: the next command may follow', key(AFTER_ENTER_MS, 'terminal', true), true)
check("Enter in an agent's tab, just now", key(0, 'agent', true), true)
check("Enter in an agent's tab, a moment later", key(AFTER_ENTER_MS, 'agent', true), false)

// Every button that approves what an agent, a page or another machine asked for is an ApproveButton, which waits for a
// moment (src/settle.ts).
const APPROVES = ['hold-approve', 'handover-grant', 'connect-ask-allow', 'host-question-same', 'host-question-another', 'web-prompt-allow', 'web-prompt-accept', 'web-prompt-download-keep', 'rdp-prompt-accept', 'prompt-accept', 'ssh-link-prompt-accept', 'core-question-confirm']
const dir = new URL('../src/components/', import.meta.url)
const pages = readdirSync(dir).filter((f) => f.endsWith('.vue')).map((f) => readFileSync(new URL(f, dir), 'utf8')).join('\n')
for (const id of APPROVES) {
  const tags = [...pages.matchAll(/<(\w+)((?:"[^"]*"|[^">])*)>/g)].filter((m) => m[2].includes(`data-testid="${id}"`)).map((m) => m[1])
  check(`${id} waits for a moment`, tags.length > 0 && tags.every((name) => name === 'ApproveButton'), true)
}

if (failed) process.exit(1)
console.log('question rules OK')
