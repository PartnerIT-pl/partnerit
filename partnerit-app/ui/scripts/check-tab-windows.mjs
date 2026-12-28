// Runs src/tab-windows.ts as two windows against a stand-in window process (src-tauri/src/tab_windows.rs has the real one
// and its tests): a tab is built in exactly one window, whatever order the events and the answers come in (job-h17y).
import { createServer } from 'vite'
import { fileURLToPath } from 'node:url'

let failed = 0
const check = (ok, what) => {
  if (!ok) {
    failed++
    console.error(`FAIL: ${what}`)
  }
}
const settle = () => new Promise((r) => setTimeout(r, 5))

const tab = { kind: 'terminal', core: 'local', terminal: 't1' }

/** One window's page: `answers` are the window process's, by command; `say` sends it an event. */
async function page(answers) {
  const callbacks = new Map()
  const listeners = new Map()
  const pointer = {}
  const calls = []
  let next = 0
  globalThis.window = globalThis
  globalThis.addEventListener = (type, f) => (pointer[type] = f)
  globalThis.removeEventListener = (type) => delete pointer[type]
  globalThis.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} }
  globalThis.__TAURI_INTERNALS__ = {
    transformCallback: (f) => (callbacks.set(++next, f), next),
    invoke: async (command, args) => {
      if (command === 'plugin:event|listen') return listeners.set(args.event, callbacks.get(args.handler)), args.handler
      if (command === 'plugin:event|unlisten') return
      calls.push([command, args])
      return answers[command]?.(args)
    },
  }
  // A module of its own for each page: a window has its own state.
  const server = await createServer({ root: fileURLToPath(new URL('..', import.meta.url)), configFile: false, logLevel: 'error', server: { middlewareMode: true, ws: false, hmr: false, watch: null }, appType: 'custom', optimizeDeps: { noDiscovery: true } })
  const m = await server.ssrLoadModule('/src/tab-windows.ts')
  const done = []
  const host = { take: (p, i) => done.push(['take', p.id, i]), leave: (p) => done.push(['leave', p.id]), stays: (e) => done.push(['stays', e.id]) }
  return { m, host, done, calls, pointer, say: (event, payload) => listeners.get(event)?.({ event, id: 0, payload }), close: () => server.close() }
}
const did = (p, list, what) => check(JSON.stringify(p.done) === JSON.stringify(list), `${what}: ${JSON.stringify(p.done)}`)

{
  // A new tab window: the tab offered to it is taken once, though the state and the event both name it.
  const offered = { id: 'a', window: 'main', generation: 1, tab, offer: { offer: 5, to: 'tab-1', index: 2 } }
  const mine = { ...offered, window: 'tab-1', generation: 6, offer: null }
  const w = await page({
    tab_window_state: () => (w.say('tab-offer', offered), { window: 'tab-1', tabs: [offered] }),
    tab_accept: () => (w.say('tab-place', { ...mine, from: 'main', why: 'moved', index: 2 }), mine),
  })
  await w.m.followTabs(w.host)
  await settle()
  did(w, [['take', 'a', 2]], 'a new window takes its tab once')
  w.say('tab-offer', offered)
  await settle()
  check(w.calls.filter(([c]) => c === 'tab_accept').length === 1, 'an offer is accepted once')
  // It leaves again, and an older event that comes late changes nothing.
  w.say('tab-place', { ...mine, window: 'main', generation: 9, from: 'tab-1', why: 'moved', index: null })
  w.say('tab-place', { ...mine, from: 'main', why: 'moved', index: 2 })
  did(w, [['take', 'a', 2], ['leave', 'a']], 'a tab that left is dropped, and a late event does not bring it back')
  check(w.m.placedTab('local', { terminal: 't1' })?.window === 'main', 'the window knows where the tab is')
  w.say('tab-gone', { id: 'a' })
  check(!w.m.placedTab('local', { terminal: 't1' }), 'a closed tab is forgotten')
  await w.close()
}

{
  // The main window's page is loaded again while a tab window closes: the event comes before the older state.
  const before = { id: 'a', window: 'tab-1', generation: 6, tab, offer: null }
  const back = { ...before, window: 'main', generation: 8 }
  const w = await page({ tab_window_state: () => (w.say('tab-place', { ...back, from: 'tab-1', why: 'window_closed', index: null }), { window: 'main', tabs: [before] }) })
  await w.m.followTabs(w.host)
  did(w, [['take', 'a', null]], 'a tab given back while the page starts is built')
  w.say('tab-place', { ...before, id: 'b', window: 'main', generation: 11, from: 'tab-2', why: 'window_closed', index: null })
  did(w, [['take', 'a', null], ['take', 'b', null]], 'a tab of a closed window is built')
  w.say('tab-offer-ended', { id: 'b', offer: 3, to: 'tab-3', window: 'main', why: 'timeout', code: null })
  check(w.done.at(-1)[0] === 'stays', 'the owner hears that its tab stays')
  await w.close()
}

{
  // The page learns where the tabs are before it follows them; one closed in between is forgotten.
  const other = { id: 'x', window: 'tab-2', generation: 3, tab, offer: null }
  let tabs = [other]
  const w = await page({ tab_window_state: () => ({ window: 'main', tabs }) })
  await w.m.learnTabs()
  check(w.m.placedTab('local', { terminal: 't1' })?.window === 'tab-2' && w.done.length === 0, 'the places are known and nothing is built')
  tabs = []
  await w.m.followTabs(w.host)
  check(!w.m.placedTab('local', { terminal: 't1' }), 'a tab closed before the page listened is forgotten')
  await w.close()
}

{
  // An offer that is gone is no failure to tell; any other is, so the owner does not wait.
  const offer = (n) => ({ id: `o${n}`, window: 'main', generation: 1, tab, offer: { offer: n, to: 'tab-1', index: null } })
  const w = await page({ tab_window_state: () => ({ window: 'tab-1', tabs: [] }), tab_accept: ({ offer: n }) => { throw { code: n === 1 ? 'tab_offer_gone' : 'core_not_linked' } } })
  await w.m.followTabs(w.host)
  w.say('tab-offer', offer(1))
  w.say('tab-offer', offer(2))
  await settle()
  check(w.done.length === 0, 'a tab that was not taken is not built')
  check(JSON.stringify(w.calls.filter(([c]) => c === 'tab_refuse').map(([, a]) => [a.offer, a.code])) === '[[2,"core_not_linked"]]', 'only a real failure is told')

  // A drag: this window reports the pointer once, after the release, and only a tab of another window.
  await w.m.hearDrags((x) => ({ strip: true, index: x }))
  const here = () => w.calls.filter(([c]) => c === 'tab_drag_here').length
  const move = (buttons) => w.pointer.pointermove({ buttons, clientX: 3, clientY: 1 })
  move(0)
  w.say('tab-drag', { from: 'tab-1', active: true })
  move(0)
  check(here() === 0, 'nothing is reported without a drag, or for a tab of this window')
  w.say('tab-drag', { from: 'main', active: true })
  move(1)
  check(here() === 0, 'nothing while the button is down')
  move(0)
  move(0)
  check(here() === 1 && w.calls.at(-1)[1].index === 3, 'the pointer is reported once, with its place on the strip')
  await w.close()
}

{
  // The page's rules (src/tab-window-rules.ts): whose a question is, when a tab can go, its place, and the claims.
  const server = await createServer({ root: fileURLToPath(new URL('..', import.meta.url)), configFile: false, logLevel: 'error', server: { middlewareMode: true, ws: false, hmr: false, watch: null }, appType: 'custom', optimizeDeps: { noDiscovery: true } })
  const r = await server.ssrLoadModule('/src/tab-window-rules.ts')
  const is = (got, want, what) => check(JSON.stringify(got) === JSON.stringify(want), `${what}: ${JSON.stringify(got)}`)
  const at = (id, window, of) => ({ id, window, tab: { core: 'local', ...of } })
  const tabs = [
    at('agent', 'tab-1', { kind: 'agent', terminal: 'a1' }),
    at('ssh', 'tab-2', { kind: 'session_view', terminal: 'v1', session: 'web01', of: 'ssh' }),
    at('serial', 'tab-3', { kind: 'person', terminal: 'v2', session: 'web01', of: 'console' }),
    at('rdp', 'tab-4', { kind: 'rdp', session: 'web01' }),
    at('kept', 'main', { kind: 'rdp', session: 'app02' }),
  ]
  const owner = (about) => r.asker(r.tabAbout(tabs, { core: 'local', ...about }))
  is(owner({ kind: 'ssh', session: 'web01' }), 'tab-2', 'a question of a session is asked where its tab is')
  is(owner({ kind: 'console', session: 'web01' }), 'tab-3', 'a session of the same name and another kind is another session')
  is(owner({ kind: 'rdp', session: 'web01' }), 'tab-4', 'also a desktop')
  is(owner({ kind: 'ssh', session: 'web01', terminal: 'a1' }), 'tab-1', 'the agent that caused it comes first')
  is(owner({ kind: 'ssh', session: 'web01', terminal: 'gone' }), 'tab-2', 'an agent without a tab leaves the session')
  is(owner({ kind: 'rdp', session: 'app02' }), 'main', 'a tab of the main window')
  is(owner({ kind: 'ssh', session: 'web09' }), 'main', 'a session without a tab')
  is(r.asker(r.tabAbout(tabs, { kind: 'ssh', core: 'other', session: 'web01' })), 'main', 'the same name on another core')
  is(['starting', 'running', 'ended', 'error'].map((s) => r.stuck(s)), ['starting', null, 'ended', 'ended'], 'only a tab that works can move')
  is(r.stuck('running', true), 'starting', 'and not while it logs in')
  is(r.reordered([1, 2, 3, 4], [4], 0), [4, 1, 2, 3], 'to the start')
  is(r.reordered([1, 2, 3, 4], [1], 4), [2, 3, 4, 1], 'to the end')
  is(r.reordered([1, 2, 3, 4], [2], 2), [1, 2, 3, 4], 'before the tab after it: where it is')
  is(r.reordered([1, 2, 3, 4], [2, 3], 0), [2, 3, 1, 4], 'a pair goes together')
  is(r.reordered([1, 2, 3, 4], [2, 3], 2), [1, 2, 3, 4], 'a pair dropped on itself stays')

  // Two windows and one window process: a question is asked in one of them at a time, whatever order things happen in.
  const holds = new Map()
  const windowOf = (name, main, fail = () => false) => {
    const w = { name, changes: 0 }
    w.claims = r.createClaims({
      main,
      retryMs: 2,
      changed: () => w.changes++,
      claim: async (q) => {
        await settle()
        if (fail()) throw { code: 'timeout' }
        const by = holds.get(q.key) ?? (holds.set(q.key, name), name)
        return { mine: by === name, window: by }
      },
      release: async (q) => void (holds.get(q.key) === name && holds.delete(q.key)),
    })
    return w
  }
  const q = { key: 'ssh:7', queue: 'ssh', id: 7, core: 'local', tab: null }
  const [main, other] = [windowOf('main', true), windowOf('tab-1', false)]
  main.claims.want([q])
  check(!main.claims.mine(q.key), 'a question is not shown before the claim is answered')
  await settle()
  await settle()
  check(main.claims.mine(q.key) && main.changes === 1, 'and is then')
  other.claims.want([{ ...q, tab: 'agent' }])
  await settle()
  await settle()
  check(!other.claims.mine(q.key), 'another window does not ask it too')
  main.claims.want([])
  check(!main.claims.mine(q.key) && main.changes === 2, 'a window whose tab left stops asking at once')
  for (let i = 0; i < 5; i++) await settle()
  check(other.claims.mine(q.key), 'the window that has the tab now asks')
  other.claims.want([])
  main.claims.want([q])
  main.claims.want([])
  for (let i = 0; i < 4; i++) await settle()
  check(!holds.has(q.key), 'a claim answered after the question went is given back')
  const [deafMain, deafTab] = [windowOf('main', true, () => true), windowOf('tab-1', false, () => true)]
  deafMain.claims.want([q])
  deafTab.claims.want([q])
  for (let i = 0; i < 3; i++) await settle()
  check(deafMain.claims.mine(q.key) && !deafTab.claims.mine(q.key), 'when the claim fails, the main window asks and no other')
  deafTab.claims.want([])
  await server.close()
}

if (failed) process.exit(1)
console.log('tab windows OK: a tab is built in one window and a question asked in one, in any order of events')
