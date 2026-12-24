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
  const login = { state: 'signed_in' }
  const start = () => [row('here', { active: true, link: link('i-0'), login: { state: 'signed_out' } }), row('far', { link: { state: 'failed' }, login }), row('gone', { link: { state: 'failed' }, login }), row('never')]
  expect('the cores left are those that still have the login', ids(leftLoggedIn('logout_incomplete', start())), ['far', 'gone'])
  expect('after a complete logout, or none, no core is marked', [leftLoggedIn('logout', start()), leftLoggedIn(null, start())], [[], []])

  let rows = start()
  const calls = []
  const left = await logOutAgain({
    list: async () => rows,
    link: async (id) => {
      calls.push(`link ${id}`)
      if (id === 'gone') throw { code: 'core_unreachable' }
      rows = rows.map((r) => (r.id === id ? { ...r, link: link('i-1') } : r))
    },
    logout: async () => {
      calls.push('logout')
      rows = rows.map((r) => (r.link?.state === 'linked' ? { ...r, login: undefined } : r))
    },
  })
  expect('the cores left are linked, then the window logs out', calls, ['link far', 'link gone', 'logout'])
  expect('one that cannot be reached stays marked', ids(left), ['gone'])
}

// Where the marks and the actions stand.
const setting = readFileSync(new URL('../src/components/CoresSetting.vue', import.meta.url), 'utf8')
const login = readFileSync(new URL('../src/components/LoginScreen.vue', import.meta.url), 'utf8')
for (const id of ['core-row-twin', 'core-twin-use', 'core-twin-remove', 'core-row-left', 'core-logout-again']) if (!setting.includes(`data-testid="${id}"`)) wrong.push(`CoresSetting.vue has no ${id}`)
for (const id of ['login-use-twin', 'login-logout-again']) if (!login.includes(`data-testid="${id}"`)) wrong.push(`LoginScreen.vue has no ${id}`)

for (const w of wrong) console.error(`core entries: ${w}`)
if (wrong.length) process.exit(1)
console.log('core entries OK: entries of one core, their actions, the cores a logout did not reach')
