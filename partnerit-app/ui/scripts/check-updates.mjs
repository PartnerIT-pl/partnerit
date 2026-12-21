// Runs src/updates.ts against stand-ins (job-q59c): the status bar states of the window and a core, the window's update
// that lists the cores that would stop matching and asks first, the terminal command typed into a tab on the right core
// (or shown when no tab can open), a core's update by its method, and the prefill that waits for the shell's prompt and
// never presses Enter. Needs a Node that runs TypeScript files (22.18 or later).
import { coreBadge, openCoreUpdate, prefill, PREFILL_LIMIT_MS, PREFILL_QUIET_MS, startWindowUpdate, windowBadge } from '../src/updates.ts'

let failed = 0
const check = (ok, what) => {
  if (!ok) {
    failed++
    console.error(`FAIL: ${what}`)
  }
}

// ---- badges
const status = (check, freshness) => ({ check, release_page: 'x', busy: false, window: { version: '0.2.9', freshness, install: {}, method: 'package', can_update: freshness === 'outdated' } })
check(windowBadge(status('checking', 'unknown')) === 'checking', 'the window shows checking while the check runs')
check(windowBadge(status('done', 'outdated')) === 'outdated', 'an older window is outdated')
check(windowBadge(status('failed', 'unknown')) === 'unknown', 'a failed check is unknown, no error')
check(windowBadge(status('off', 'unknown')) === 'unknown', 'a development build is unknown')
check(coreBadge({ core: 'c', freshness: 'outdated', matches_window: false, linked: false, method: 'terminal', can_update: true }, 'done') === 'mismatch', 'a core whose protocol is not compatible with the window is a mismatch first')
check(coreBadge({ core: 'c', freshness: 'current', matches_window: true, linked: true, method: 'terminal', can_update: false }, 'done') === 'current', 'a current core')
check(coreBadge(null, 'checking') === 'checking' && coreBadge(null, 'done') === 'unknown', 'no core status yet')

// ---- the window's update
function windowDeps(plan, started, { confirm = true, tabFails = false } = {}) {
  const seen = { asked: null, started: 0, tabs: [], shown: [] }
  return {
    seen,
    deps: {
      plan: async () => {
        if (plan instanceof Error) throw { code: plan.message }
        return plan
      },
      confirm: async (p) => {
        seen.asked = p
        return confirm
      },
      start: async () => {
        seen.started++
        return started
      },
      openPrefilledTab: async (core, command) => {
        if (tabFails) throw { code: 'core_not_linked' }
        seen.tabs.push({ core, command })
      },
      showCommand: (c) => seen.shown.push(c),
    },
  }
}
const plan = { from: '0.2.9', to: '0.3.0', method: 'package', elevation: 'polkit', local_core_with_window: true, restarts: true, mismatching: [{ core: 'ssh:op@jump', transport: 'ssh', name: 'jump', host: 'jump.example.test', version: '0.2.9', known: true }] }

{
  const { seen, deps } = windowDeps(plan, { started: 'running' })
  const r = await startWindowUpdate(deps)
  check(r.outcome === 'running', 'a running update')
  check(seen.asked?.mismatching?.[0]?.core === 'ssh:op@jump', 'the confirmation gets the cores that would stop linking')
}
{
  const { seen, deps } = windowDeps(plan, { started: 'running' }, { confirm: false })
  const r = await startWindowUpdate(deps)
  check(r.outcome === 'declined' && seen.started === 0, 'a declined confirmation starts nothing')
}
{
  const { seen, deps } = windowDeps(new Error('update_not_needed'), { started: 'running' })
  const r = await startWindowUpdate(deps)
  check(r.outcome === 'failed' && r.code === 'update_not_needed' && seen.asked === null, 'a refused plan asks nothing')
}
{
  const { seen, deps } = windowDeps({ ...plan, method: 'terminal' }, { started: 'terminal', command: 'sudo pacman -Syu', tab_core: 'local' })
  const r = await startWindowUpdate(deps)
  check(r.outcome === 'tab' && seen.tabs[0]?.core === 'local' && seen.tabs[0]?.command === 'sudo pacman -Syu', 'Arch: the command typed into a tab on the local core')
}
{
  const { seen, deps } = windowDeps({ ...plan, method: 'terminal' }, { started: 'terminal', command: 'sudo pacman -Syu', tab_core: 'local' }, { tabFails: true })
  const r = await startWindowUpdate(deps)
  check(r.outcome === 'command' && seen.shown[0] === 'sudo pacman -Syu', 'a tab that cannot open leaves the command shown')
}
{
  const { seen, deps } = windowDeps({ ...plan, method: 'terminal' }, { started: 'terminal', command: 'sudo dnf upgrade --refresh partnerit-0.3.0' })
  const r = await startWindowUpdate(deps)
  check(r.outcome === 'command' && seen.tabs.length === 0, 'no local core: the command for copying')
}

// ---- a core's update
function coreDeps() {
  const seen = { tabs: [], shown: [], wizard: [], page: 0, started: [] }
  return {
    seen,
    deps: {
      start: async (core) => {
        seen.started.push(core)
        return { started: 'running' }
      },
      openPrefilledTab: async (core, command) => seen.tabs.push({ core, command }),
      showCommand: (c) => seen.shown.push(c),
      openWizard: (core) => seen.wizard.push(core),
      openReleasePage: () => seen.page++,
    },
  }
}
const remote = { core: 'ssh:op@jump', freshness: 'outdated', matches_window: true, linked: true, method: 'terminal', command: "sudo dnf upgrade --refresh 'partnerit-core-0.3.0'", tab_core: 'ssh:op@jump', can_update: true }
{
  const { seen, deps } = coreDeps()
  const r = await openCoreUpdate(remote, deps)
  check(r.outcome === 'tab' && seen.tabs[0].core === 'ssh:op@jump', 'a linked remote core: the command in a tab on that core')
  check(seen.started.length === 0, 'the window starts nothing on another computer')
}
{
  const { seen, deps } = coreDeps()
  const r = await openCoreUpdate({ ...remote, linked: false, matches_window: false, tab_core: undefined }, deps)
  check(r.outcome === 'command' && seen.tabs.length === 0 && seen.shown.length === 1, 'a core that does not link: the command for copying, no tab')
}
{
  const { seen, deps } = coreDeps()
  const r = await openCoreUpdate({ ...remote, core: 'local', method: 'package', command: undefined, tab_core: undefined }, deps)
  check(r.outcome === 'running' && seen.started[0] === 'local', "the local core's package update runs in the window")
}
{
  const { seen, deps } = coreDeps()
  check((await openCoreUpdate({ ...remote, method: 'wizard' }, deps)).outcome === 'wizard' && seen.wizard[0] === 'ssh:op@jump', 'a wizard core opens the wizard')
  check((await openCoreUpdate({ ...remote, method: 'manual' }, deps)).outcome === 'release_page' && seen.page === 1, 'a manual core opens the release page')
}

// ---- the prefill
function fakeTerminal() {
  let now = 0
  const timers = new Map()
  let next = 1
  const t = { listeners: new Set(), typed: [], offs: 0 }
  const deps = {
    onOutput: (seen) => {
      t.listeners.add(seen)
      return () => {
        t.offs++
        t.listeners.delete(seen)
      }
    },
    type: async (text) => t.typed.push(text),
    setTimeout: (f, ms) => {
      const id = next++
      timers.set(id, { at: now + ms, f })
      return id
    },
    clearTimeout: (id) => timers.delete(id),
  }
  const advance = async (ms) => {
    const until = now + ms
    for (;;) {
      const due = [...timers.entries()].filter(([, v]) => v.at <= until).sort((a, b) => a[1].at - b[1].at)[0]
      if (!due) break
      timers.delete(due[0])
      now = due[1].at
      due[1].f()
      await Promise.resolve()
    }
    now = until
    await Promise.resolve()
  }
  const print = () => t.listeners.forEach((l) => l())
  return { t, deps, advance, print }
}
{
  const { t, deps, advance, print } = fakeTerminal()
  const done = prefill('sudo pacman -Syu', deps)
  print()
  await advance(PREFILL_QUIET_MS - 100)
  check(t.typed.length === 0, 'nothing is typed while the shell still prints')
  print()
  await advance(PREFILL_QUIET_MS + 1)
  await done
  check(t.typed.length === 1 && t.typed[0] === 'sudo pacman -Syu', 'typed once the shell is quiet after printing')
  check(!t.typed[0].includes('\r') && !t.typed[0].includes('\n'), 'no Enter')
  check(t.offs === 1 && t.listeners.size === 0, 'the output watch is removed')
}
{
  const { t, deps, advance } = fakeTerminal()
  const done = prefill('echo a\necho b\r', deps)
  await advance(PREFILL_LIMIT_MS + 1)
  await done
  check(t.typed[0] === 'echo a echo b ', 'a silent shell gets the command after the limit, line breaks flattened')
}

if (failed) {
  console.error(`check-updates: ${failed} failed`)
  process.exit(1)
}
console.log('check-updates: ok')
