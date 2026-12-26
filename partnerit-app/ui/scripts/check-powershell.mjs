// The view of an RDP session's PowerShell without a page (src/powershell-log.ts, powershell-text.ts, powershell-session.ts):
// what the pages of commands add up to, the person's earlier commands, the password's way out of its field, and a sentence
// in both languages for every refusal, compared with the Rust sources. Node runs the .ts file as it is.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { CommandHistory, firstLines, firstPage, laterPage, leavesText, MAX_COMMANDS, NOT_SET, notSetReason, refusedWithoutControl, sendSecret, variableForm, variableName, waitingCount } from '../src/powershell-log.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
// A checkout on Windows ends the lines with CRLF.
const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8').replaceAll('\r\n', '\n')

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

// ---- the session's log against a stand-in core (powershell-session.ts, api.ts as they are; only the window's IPC is not there)
{
  const core = { session: 'a', entries: [], revision: 0, budget: 3, asked: [] }
  /** A core as rdp-tools/src/powershell.rs pages it: an answer holds at most `budget` commands, whatever is asked for. */
  const view = ({ after, limit = 50 }) => {
    core.asked.push(after ?? null)
    const most = Math.min(limit, core.budget)
    const bare = (list) => list.map(({ changed: _, ...x }) => x)
    if (after === undefined || after === null) {
      const newest = core.entries.slice(-most)
      return { powershell: {}, entries: bare(newest), next: core.revision, more: false, earlier: newest.length < core.entries.length || core.entries[0]?.number > 1 }
    }
    const all = core.entries.filter((x) => x.changed > after).sort((a, b) => a.changed - b.changed)
    const some = all.slice(0, most)
    const more = some.length < all.length
    return { powershell: {}, entries: bare(some), next: more ? some.at(-1).changed : core.revision, more, earlier: false }
  }
  const run = (n = 1) => {
    for (let i = 0; i < n; i++) core.entries.push({ ...e((core.entries.at(-1)?.number ?? 0) + 1, 'done', `${core.session}-${core.entries.length}`), changed: ++core.revision })
  }
  const another = (session) => Object.assign(core, { session, entries: [], revision: 0 })
  globalThis.window = { __TAURI_INTERNALS__: { invoke: async (cmd, args) => (cmd === 'rdp_powershell_view' ? view(args) : 0), transformCallback: () => 0 } }
  const { createServer } = await import('vite')
  const vite = await createServer({ root: fileURLToPath(new URL('..', import.meta.url)), configFile: false, appType: 'custom', logLevel: 'error', optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, hmr: false, ws: false, watch: null } })
  try {
    const { PowerShellSession } = await vite.ssrLoadModule('/src/powershell-session.ts')
    const settled = () => new Promise((r) => setTimeout(r, 20))
    const jobs = (s) => s.state.entries.map((x) => x.job).join(' ')
    const opened = async () => {
      const s = new PowerShellSession('ai-srv01', 'local')
      s.setVisible(true)
      await settled()
      return s
    }

    run(3)
    const s = await opened()
    expect('the commands are read when the view is shown', jobs(s), 'a-0 a-1 a-2')
    const before = core.asked.length
    s.changed(core.revision)
    await settled()
    expect('a change that was read already asks nothing', core.asked.length, before)
    another('b')
    run()
    s.changed(core.revision)
    await settled()
    expect('a lower number is another session of the name: its commands are shown', jobs(s), 'b-0')

    // As many changes as the old one, and nothing that says so but the session's row that was gone.
    another('c')
    run()
    s.setVisible(false)
    s.ended()
    expect('the commands of an ended session stay', jobs(s), 'b-0')
    s.setVisible(true)
    await settled()
    expect('a session that comes back is read anew', jobs(s), 'c-0')
    s.dispose()

    another('d')
    run(8)
    const t = await opened()
    expect('one answer holds the newest commands', [jobs(t), t.state.earlier], ['d-5 d-6 d-7', true])
    await t.readEarlier()
    expect('all that the core keeps is read, and none is said to be gone', [t.state.entries.length, t.state.earlier, t.state.allRead], [8, false, true])
    t.ended()
    t.changed(core.revision - 1)
    await settled()
    expect('the same session after all keeps what is shown', [t.state.entries.length, t.state.allRead], [8, true])
    core.entries.splice(0, 4)
    run(2)
    t.changed(core.revision)
    await settled()
    await t.readEarlier()
    expect('what is shown stays, also what the core no longer keeps', [t.state.entries.length, t.state.earlier], [10, false])
    t.dispose()
    const u = await opened()
    await u.readEarlier()
    expect('commands that are really gone are said to be', [u.state.entries.length, u.state.earlier, u.state.allRead], [6, true, true])
    u.dispose()
  } finally {
    await vite.close()
  }
}

// ---- a refusal that taking control answers
expect('the refusals for want of control', ['not_paused', 'session_handing_over', 'session_handed_over', 'worker_busy'].map((kind) => refusedWithoutControl({ data: { kind } })), [true, true, true, false])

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
  // What stands in parentheses explains a kind and can name a state, which is no kind.
  const listed = (contract.match(/Kinds: ([\s\S]*?)\n\/\/!\n/)?.[1] ?? '').replace(/\([^)]*\)/g, '')
  const kinds = [...listed.matchAll(/`([a-z_]+)`/g)].map((m) => m[1])
  if (kinds.length < 19 || !kinds.includes('password_not_set') || !kinds.includes('worker_not_entered')) wrong.push('the list of the kinds of refusal in crates/services/src/rdp_powershell.rs is not found')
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
    for (const s of ['disabled', 'not_started', 'no_drive', 'not_entered', 'no_heartbeat', 'starting', 'idle', 'closed', 'stopped', 'busy', 'not_answering']) if (!powershell.state[s]) wrong.push(`${lang}: no words for the state "${s}"`)
  }
}

for (const w of wrong) console.error(`powershell: ${w}`)
if (wrong.length) process.exit(1)
console.log('powershell OK: the pages, the earlier commands, the password and the refusals')
