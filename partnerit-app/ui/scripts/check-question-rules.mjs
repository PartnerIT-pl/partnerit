// Runs src/question-rules.ts: which question is shown next, and when
// a person counts as typing somewhere else. Needs a Node that runs TypeScript files (22.18 or later). What the page does
// with these rules is checked with real keys by scripts/preview-shots.mjs ("a question that goes away while its answer is
// typed", "the questions take turns", "a question while the person types elsewhere").
import { readdirSync, readFileSync } from 'node:fs'
import { AFTER_ENTER_MS, nextQuestion, QUEUES, stillTyping, takesTurn, TYPING_MS } from '../src/question-rules.ts'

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

// While the person types or connects, a question they did not cause would only wait: it does not go before theirs.
const busy = (...asked) => nextQuestion(asked, true)?.key ?? null
const [agents, own, onTab] = [q('a', 'rdp', 1), q('b', 'vnc', 2, { own: true }), q('c', 'ssh', 3, { place: 3 })]
check('the kinds in their order while the person is at rest', next(agents, own), 'a')
check("the person's own first while they type or connect", busy(agents, own), 'b')
check('then the one that is seen on the shown tab', busy(agents, onTab), 'c')
check("a waiting question gives its turn to the person's own", takesTurn(agents, own), true)
check('and to one on the shown tab', takesTurn(agents, onTab), true)
check('not to another that would wait as well', takesTurn(agents, q('d', 'link', 4)), false)
check('one on the shown tab keeps it before a dialog that would wait', takesTurn(onTab, agents), false)

const key = (idle, where, enter = false) => stillTyping({ idle, where, enter })
check('nothing pressed yet', stillTyping(null), false)
for (const where of ['agent', 'terminal', 'field']) {
  check(`a key just now, in a ${where}`, key(0, where), true)
  check(`a short pause, in a ${where}`, key(TYPING_MS - 1, where), true)
  check(`a long pause, in a ${where}`, key(TYPING_MS, where), false)
}
check('Enter in a field may begin a new line', key(TYPING_MS - 1, 'field', true), true)
check('a button in the form, just now', key(0, 'button'), true)
check('a button in the form, a moment later', key(AFTER_ENTER_MS, 'button'), false)
check('Enter in a terminal: the next command may follow', key(AFTER_ENTER_MS, 'terminal', true), true)
check("Enter in an agent's tab, just now", key(0, 'agent', true), true)
check("Enter in an agent's tab, a moment later", key(AFTER_ENTER_MS, 'agent', true), false)

// Every button that approves what an agent, a page or another machine asked for is an ApproveButton, which waits for a
// moment (src/settle.ts).
const APPROVES = ['hold-approve', 'handover-grant', 'connect-ask-allow', 'host-question-same', 'host-question-another', 'web-prompt-allow', 'web-prompt-accept', 'web-prompt-download-keep', 'rdp-prompt-accept', 'rdp-prompt-entra', 'prompt-accept', 'ssh-link-prompt-accept', 'core-question-confirm']
const dir = new URL('../src/components/', import.meta.url)
const pages = readdirSync(dir).filter((f) => f.endsWith('.vue')).map((f) => readFileSync(new URL(f, dir), 'utf8')).join('\n')
for (const id of APPROVES) {
  const tags = [...pages.matchAll(/<(\w+)((?:"[^"]*"|[^">])*)>/g)].filter((m) => m[2].includes(`data-testid="${id}"`)).map((m) => m[1])
  check(`${id} waits for a moment`, tags.length > 0 && tags.every((name) => name === 'ApproveButton'), true)
}

if (failed) process.exit(1)
console.log('question rules OK')
