// Runs src/terminal-clipboard.ts over the sequences programs send (OSC 52) and over the rule that says when one may write
// the clipboard. Needs a Node that runs TypeScript files (22.18 or later); the file's import of Tauri is never reached.
import { CopyGate, INPUT_WINDOW_MS, LastWrite, MAX_TEXT_BYTES, parseOsc52 } from '../src/terminal-clipboard.ts'

const b64 = (text) => Buffer.from(text, 'utf8').toString('base64')
const bytes64 = (bytes) => Buffer.from(bytes).toString('base64')
const write = (text) => ({ kind: 'write', text })
const ignore = (reason) => ({ kind: 'ignore', reason })

const POLISH = 'Zażółć gęślą jaźń'
const EMOJI = 'ok \u{1F60E} \u{1F468}\u200D\u{1F4BB}'
const MULTILINE = 'line one\n\tline two\r\nline three'
const long = 'x'.repeat(MAX_TEXT_BYTES)

// [case, the payload after "52;", what the parser says]
const PARSE = [
  ['plain text, clipboard', `c;${b64('hello')}`, write('hello')],
  ['Polish letters', `c;${b64(POLISH)}`, write(POLISH)],
  ['emoji, also joined', `c;${b64(EMOJI)}`, write(EMOJI)],
  ['lines and a tab', `c;${b64(MULTILINE)}`, write(MULTILINE)],
  ['empty selection field', `;${b64('hello')}`, write('hello')],
  ['primary selection', `p;${b64('hello')}`, write('hello')],
  ['secondary selection', `s;${b64('hello')}`, write('hello')],
  ['several selections, one is the clipboard', `pc;${b64('hello')}`, write('hello')],
  ['no padding', `c;${b64('ab')}`.replace(/=+$/, ''), write('ab')],
  ['a cut buffer only', `0;${b64('hello')}`, ignore('selection')],
  ['a query', 'c;?', ignore('query')],
  ['a query with an empty selection', ';?', ignore('query')],
  ['an empty text (a request to clear)', 'c;', ignore('empty')],
  ['an empty text, encoded', `c;${b64('')}`, ignore('empty')],
  ['no separator', b64('hello'), ignore('invalid')],
  ['not base64', 'c;***', ignore('invalid')],
  ['base64 with a space', `c;${b64('hello')} `, ignore('invalid')],
  ['impossible length', 'c;QUJDR', ignore('invalid')],
  ['invalid UTF-8', `c;${bytes64([0xff, 0xfe, 0x41])}`, ignore('invalid')],
  ['a cut UTF-8 sequence', `c;${bytes64([0xc5])}`, ignore('invalid')],
  ['exactly the limit', `c;${b64(long)}`, write(long)],
  ['one byte over the limit', `c;${b64(long + 'x')}`, ignore('too_large')],
  ['far over the limit', `c;${'A'.repeat(9_000_000)}`, ignore('too_large')],
]

let failed = 0
const check = (name, ok, detail = '') => {
  if (!ok) {
    failed++
    console.error(`FAIL ${name}${detail ? `: ${detail}` : ''}`)
  }
}

for (const [name, data, want] of PARSE) {
  const t0 = performance.now()
  const got = parseOsc52(data)
  const ms = performance.now() - t0
  check(name, JSON.stringify(got) === JSON.stringify(want), `got ${JSON.stringify(got).slice(0, 120)}`)
  check(`${name} (time)`, ms < 250, `${ms.toFixed(0)} ms`)
}

// The rule: focus, a person's input, and the time since it.
const gate = new CopyGate()
check('no input yet', !gate.accepts(1000, true))
gate.noteInput(1000)
check('input, focused, at once', gate.accepts(1000, true))
check('input, focused, inside the window', gate.accepts(1000 + INPUT_WINDOW_MS, true))
check('input, focused, after the window', !gate.accepts(1000 + INPUT_WINDOW_MS + 1, true))
check('input, not focused', !gate.accepts(1500, false))
check('input in the future of the check', !gate.accepts(500, true))
gate.noteInput(10_000)
check('a later input renews it', gate.accepts(10_000 + INPUT_WINDOW_MS, true))
gate.reset()
check('a replayed screen forgets the input', !gate.accepts(10_100, true))

// However many texts come, one write runs at a time and the last text is the one that stays.
{
  const sent = []
  let running = 0
  let most = 0
  const w = new LastWrite(async (text) => {
    most = Math.max(most, ++running)
    await new Promise((r) => setTimeout(r, 5))
    running--
    if (text === 'refused') throw new Error('refused')
    sent.push(text)
  })
  const all = []
  for (let i = 0; i < 10_000; i++) all.push(w.write(`text ${i}`))
  await Promise.all(all)
  check('a flood of texts: the first and the last are written, one at a time', most === 1 && JSON.stringify(sent) === JSON.stringify(['text 0', 'text 9999']), `${sent.length} writes, ${most} at once`)
  let refused = false
  await w.write('refused').catch(() => (refused = true))
  await w.write('after')
  check('a refused write is told, and the next one goes', refused && sent.at(-1) === 'after', String(sent.at(-1)))
}

if (failed > 0) {
  console.error(`terminal-clipboard: ${failed} check(s) failed`)
  process.exit(1)
}
console.log(`terminal-clipboard: ${PARSE.length} sequences and 8 rules of the gate, and the writes one at a time, as expected`)
