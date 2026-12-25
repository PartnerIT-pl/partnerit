// The view of an RDP session's PowerShell without a page (src/powershell-log.ts, powershell-text.ts, powershell-session.ts):
// what the pages of commands add up to, the person's earlier commands, the password's way out of its field, and a sentence
// in both languages for every refusal, compared with the Rust sources. Node runs the .ts file as it is.
import { readFileSync } from 'node:fs'
import { CommandHistory, firstLines, firstPage, laterPage, leavesText, MAX_COMMANDS, NOT_SET, notSetReason, sendSecret, variableForm, variableName, waitingCount } from '../src/powershell-log.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8')

const e = (number, state = 'done', job = `job-${number}`) => ({ number, job, state })
const page = (entries, next, more = false, earlier = false) => ({ entries, next, more, earlier, powershell: {} })
const numbers = (log) => log.entries.map((x) => `${x.number}:${x.state}`)

// ---- the cursor and the pages
{
  const first = firstPage(page([e(2), e(1), e(3, 'running')], 7))
  expect('the first page is in the order of the commands', [numbers(first), first.next, first.earlier], [['1:done', '2:done', '3:running'], 7, false])
  const later = laterPage(first, page([e(4, 'waiting'), e(3)], 9))
  expect('a changed command takes the place of the one with its number', numbers(later), ['1:done', '2:done', '3:done', '4:waiting'])
  expect('the cursor goes on', later.next, 9)
  expect('the first page is not changed in place', numbers(first), ['1:done', '2:done', '3:running'])
  expect('nothing new changes nothing', numbers(laterPage(later, page([], 9))), numbers(later))
  expect('the commands that wait are counted', waitingCount(later), 1)
}
{
  const log = firstPage(page([e(8), e(9)], 30))
  expect('a cursor that goes back is another session', laterPage(log, page([e(1, 'done', 'x')], 1)), null)
  expect('the same number with another job is another session', laterPage(log, page([e(9, 'done', 'x')], 40)), null)
}
{
  const cut = firstPage(page([e(51), e(52)], 80, false, true))
  expect('a change of a command older than the list does not leave a gap in it', numbers(laterPage(cut, page([e(3), e(53)], 82))), ['51:done', '52:done', '53:done'])
  const full = firstPage(page(Array.from({ length: MAX_COMMANDS }, (_, i) => e(i + 1)), 200))
  const over = laterPage(full, page([e(201), e(202)], 202))
  expect('the list keeps as many commands as the core', [over.entries.length, over.entries[0].number, over.earlier], [MAX_COMMANDS, 3, true])
}

// ---- the person's earlier commands
{
  const h = new CommandHistory()
  expect('without commands the arrows do nothing', [h.older('x'), h.newer()], [null, null])
  for (const c of ['one', 'two', 'two', 'three']) h.add(c)
  expect('a command repeated at once is kept once', h.size, 3)
  expect('back to the first', [h.older('draft'), h.older('three'), h.older('two'), h.older('one')], ['three', 'two', 'one', null])
  expect('forward to what was typed', [h.newer(), h.newer(), h.newer(), h.newer()], ['two', 'three', 'draft', null])
  h.older('')
  h.reset()
  expect('after typing it starts at the newest again', h.older('new text'), 'three')
  expect('Up leaves the text in its first line only', [leavesText('ab\ncd', 1, 1, 'ArrowUp'), leavesText('ab\ncd', 4, 4, 'ArrowUp')], [true, false])
  expect('Down leaves it in its last line only', [leavesText('ab\ncd', 1, 1, 'ArrowDown'), leavesText('ab\ncd', 4, 4, 'ArrowDown')], [false, true])
  expect('a selection is not left', leavesText('ab', 0, 2, 'ArrowUp'), false)
}

// ---- long texts
expect('a short output is whole, without its last empty line', firstLines('a\r\nb\r\n', 20), { text: 'a\r\nb', total: 2, cut: false })
{
  const long = firstLines(Array.from({ length: 60 }, (_, i) => `line ${i}`).join('\n'), 20)
  expect('a long one shows its beginning and says how many lines it has', [long.text.split('\n').length, long.total, long.cut], [20, 60, true])
  const wide = firstLines('😀'.repeat(20_000), 20)
  expect('one endless line is cut, and not inside a character', [wide.cut, /[\uD800-\uDBFF]$/.test(wide.text), wide.text.length <= 6000], [true, false, true])
}

// ---- the password
{
  const field = { value: 'fake-test-password' }
  let atCall
  const answer = await sendSecret(field, async (value) => {
    atCall = field.value
    return value.length
  })
  expect('the field is empty before the core is asked', [atCall, field.value, answer], ['', '', 18])
  field.value = 'fake-test-password'
  await sendSecret(field, () => Promise.reject(new Error('refused'))).catch(() => {})
  expect('and it stays empty after a refusal', field.value, '')
  expect('the variable is taken with or without its $', [variableName(' $db '), variableName('db')], ['db', 'db'])
  expect('the form of its name', ['db', '_a1', '1a', 'a-b', '', 'x'.repeat(65)].map(variableForm), [true, true, false, false, false, false])

  const form = read('../src/components/PowerShellPassword.vue')
  const input = form.slice(form.indexOf('<input id="powershell-secret"')).split('/>')[0]
  if (!/type="password"/.test(input) || /v-model|:value/.test(input)) wrong.push('the password field is not a hidden field that Vue knows nothing of')
  if (!/finally \{\s*clear\(\)/.test(form) || !/onBeforeUnmount\(\(\) => \{[^}]*clear\(\)/.test(form) || !/function close\(\): void \{\s*clear\(\)/.test(form)) wrong.push('the password field is not cleared on an error or when the form closes')
  const session = read('../src/powershell-session.ts')
  if (/history\.add\((?!command\))/.test(session) || !/sendSecret\(field/.test(session)) wrong.push('the password does not go straight from its field into the call')
}

// ---- a sentence for every refusal
{
  const crates = '../../crates/'
  const contract = read(`${crates}services/src/rdp_powershell.rs`)
  // The kinds of refusal as the core's contract lists them.
  const listed = contract.match(/Kinds: ([\s\S]*?)\n\/\/!\n/)?.[1] ?? ''
  const kinds = [...listed.matchAll(/`([a-z_]+)`/g)].map((m) => m[1])
  if (kinds.length < 19 || !kinds.includes('password_not_set')) wrong.push('the list of the kinds of refusal in crates/services/src/rdp_powershell.rs is not found')
  const rust = read(`${crates}rdp-tools/src/powershell.rs`)
  for (const [start] of NOT_SET) if (!rust.includes(`"${start}`)) wrong.push(`crates/rdp-tools says "${start}…" differently, so the page shows it in English`)
  if (!rust.includes('"The password was not set: {why}"')) wrong.push('crates/rdp-tools begins password_not_set differently')
  const known = (rust.match(/not_set\(\s*"/g) ?? []).length
  if (known !== NOT_SET.length) wrong.push(`crates/rdp-tools has ${known} reasons for password_not_set, the page ${NOT_SET.length}`)
  expect('a reason is found behind the beginning of the sentence', notSetReason('The password was not set: PowerShell did not answer in time. Start it again.'), 'noAnswer')
  expect('a new one is shown as it is', notSetReason('something else'), null)
  for (const lang of ['en', 'pl']) {
    const { powershell } = JSON.parse(read(`../src/locales/${lang}.json`))
    for (const kind of kinds) if (!powershell.error[kind]) wrong.push(`${lang}: no sentence for "${kind}"`)
    for (const [, key] of [...NOT_SET, ['', 'other']]) if (!powershell.error.password_not_set[key]) wrong.push(`${lang}: no sentence for password_not_set "${key}"`)
    for (const s of ['disabled', 'not_started', 'no_drive', 'no_heartbeat', 'starting', 'idle', 'closed', 'stopped', 'busy', 'not_answering']) if (!powershell.state[s]) wrong.push(`${lang}: no words for the state "${s}"`)
  }
}

for (const w of wrong) console.error(`powershell: ${w}`)
if (wrong.length) process.exit(1)
console.log('powershell OK: the pages, the earlier commands, the password and the refusals')
