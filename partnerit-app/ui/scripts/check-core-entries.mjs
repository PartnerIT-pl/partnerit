// The list of cores: two entries that lead to one core (src/core-twins.ts), and the cores a logout did not reach
// (src/logout-left.ts).
import { readFileSync } from 'node:fs'
import { twinActions, twinsOf } from '../src/core-twins.ts'
import { leftLoggedIn, logOutAgain } from '../src/logout-left.ts'

const wrong = []
const expect = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`${what}: ${JSON.stringify(got)}, not ${JSON.stringify(want)}`)
}
const ids = (rows) => rows.map((r) => r.id)
const link = (instance, host = 'jump', account = 'op') => ({ state: 'linked', instance, host, account })
const row = (id, over = {}) => ({ id, transport: 'wss', active: false, core: { instance: 'i-1', host: 'jump', account: 'op' }, ...over })

{
  const a = row('a')
  const ssh = row('b', { transport: 'ssh', core: undefined, link: link('i-1') })
  const rows = [a, ssh, row('c', { core: { instance: 'i-2', host: 'jump', account: 'op' } }), row('d', { core: undefined })]
  expect('an entry linked to the core another entry was paired with', ids(twinsOf(rows, a)), ['b'])
  expect('and the other way round', ids(twinsOf(rows, ssh)), ['a'])
  expect('an entry whose core is not known has no twin', ids(twinsOf(rows, rows[3])), [])
  expect('a copied machine is another core', ids(twinsOf([a, row('x', { core: { instance: 'i-1', host: 'jump-copy', account: 'op' } })], a)), [])
  expect("the link's word goes before what was kept", ids(twinsOf([a, row('y', { link: link('i-9') })], a)), [])

  const offer = (r, stopped, twins = [ssh]) => ((o) => [o.use?.id ?? null, o.remove])(twinActions(r, twins, stopped))
  expect('an entry that is not in use offers the other one and its own removal', offer(a, false), ['b', true])
  expect('the other one in use needs no button', offer(a, false, [{ ...ssh, active: true }]), [null, true])
  expect('the entry in use offers nothing while it works', offer({ ...a, active: true }, false), [null, false])
  expect('but does when its sign-in stopped', offer({ ...a, active: true }, true), ['b', true])
  expect('the core of this computer is never removed', offer(row('local', { transport: 'local' }), false), ['b', false])
  expect('an entry alone offers nothing', offer(a, true, []), [null, false])
}
{
  // The window as it is: asking for a link only starts it and drops the core's login; the link comes up or fails later.
  const failed = (reconnect) => ({ state: 'failed', code: 'x', reconnect })
  const rowsOf = (...left) => [row('here', { active: true, link: link('i-0'), login: { state: 'signed_out' } }), row('never', { link: failed() }), ...left]
  const run = async (left, ends) => {
    let rows = rowsOf(...left)
    let clock = 0
    const due = []
    const calls = []
    const set = (id, over) => (rows = rows.map((r) => (r.id === id ? { ...r, ...over } : r)))
    const still = await logOutAgain({
      list: async () => rows,
      link: async (id) => {
        calls.push(`link ${id}`)
        if (ends[id].refused) throw { code: 'core_not_found' }
        if (!rows.find((r) => r.id === id).link?.reconnect) set(id, { link: { state: 'none' }, login: undefined })
        due.push({ at: ends[id].after, id, link: ends[id].link })
      },
      logout: async () => {
        calls.push(`logout at ${clock >= 60_000 ? 'the limit' : clock}`)
        rows = rows.map((r) => (r.link?.state === 'linked' ? { ...r, login: { state: 'signed_out' }, logout_left: undefined } : r))
      },
      sleep: async (ms) => {
        clock += ms
        for (const d of due) if (d.at <= clock) set(d.id, { link: d.link })
      },
    })
    return [calls, ids(still)]
  }
  const left = (id, l = failed()) => row(id, { link: l, login: { state: 'signed_in' }, logout_left: true })
  expect('the cores left are those the window marks', ids(leftLoggedIn(rowsOf(left('far')))), ['far'])
  expect('the logout waits for the links', await run([left('far')], { far: { after: 1000, link: link('i-1') } }), [['link far', 'logout at 1000'], []])
  expect('one that cannot be reached stays marked, although its login is not known any more', await run([left('far'), left('gone')], { far: { after: 500, link: link('i-1') }, gone: { after: 2000, link: failed() } }), [['link far', 'link gone', 'logout at 2000'], ['gone']])
  expect('a link that neither comes up nor fails ends the wait', await run([left('mute')], { mute: { after: Infinity } }), [['link mute', 'logout at the limit'], ['mute']])
  expect('a refused attempt is not waited for', await run([left('odd')], { odd: { refused: true } }), [['link odd', 'logout at 0'], ['odd']])
  const waiting = (attempt) => failed({ attempt, retry_in_s: 4 })
  expect('a link the window makes again by itself has failed when its next try is due', await run([left('lost', waiting(2))], { lost: { after: 750, link: waiting(3) } }), [['link lost', 'logout at 750'], ['lost']])
  expect('and is waited for before that', await run([left('lost', waiting(2))], { lost: { after: 750, link: link('i-1') } }), [['link lost', 'logout at 750'], []])
}

// Where the marks and the actions stand.
const setting = readFileSync(new URL('../src/components/CoresSetting.vue', import.meta.url), 'utf8')
const login = readFileSync(new URL('../src/components/LoginScreen.vue', import.meta.url), 'utf8')
for (const id of ['core-row-twin', 'core-twin-use', 'core-twin-remove', 'core-row-left', 'core-logout-again']) if (!setting.includes(`data-testid="${id}"`)) wrong.push(`CoresSetting.vue has no ${id}`)
for (const id of ['login-use-twin', 'login-logout-again']) if (!login.includes(`data-testid="${id}"`)) wrong.push(`LoginScreen.vue has no ${id}`)

// Before an entry is removed, every other entry of the core is named, this computer's own core included.
for (const l of ['en', 'pl']) {
  const { twin } = JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).cores.remove
  expect(`${l}: what each kind of entry loses`, Object.keys(twin).sort(), ['local', 'rdp', 'ssh', 'wss'])
}
if (!/<p v-for="twin in twins"[^>]*data-testid="core-remove-twin"/.test(readFileSync(new URL('../src/components/CoreRemoveConfirm.vue', import.meta.url), 'utf8'))) wrong.push('CoreRemoveConfirm.vue does not name every other entry of the core')

for (const w of wrong) console.error(`core entries: ${w}`)
if (wrong.length) process.exit(1)
console.log('core entries OK: entries of one core, their actions, the cores a logout did not reach')
