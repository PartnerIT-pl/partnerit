// Runs src/updates.ts against stand-ins (job-q59c): the status bar states of the window and a core, the window's update
// that lists the cores that would stop matching and asks first, the terminal command typed into a tab on the right core
// (or shown when no tab can open), a core's update by its method, and the prefill that waits for the shell's prompt and
// never presses Enter. Needs a Node that runs TypeScript files (22.18 or later).
import { askForUpdates, checkedText, checkOffered, coreBadge, coreOffer, olderThan, openCoreUpdate, prefill, PREFILL_LIMIT_MS, PREFILL_QUIET_MS, startWindowUpdate, windowBadge } from '../src/updates.ts'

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
check(windowBadge(status('failed', 'outdated')) === 'outdated' && !checkOffered(status('failed', 'outdated')), 'a failed repeat keeps the update that is known')
check(windowBadge(status('checking', 'outdated')) === 'checking', 'a repeat that runs is shown, also beside a known release')
{
  const said = (more) => checkedText((key, w) => `${key} ${w.latest}`, { ...status('failed', 'unknown'), ...more })
  check(said({ problem: 'not_reached' }) === 'updates.check.failed ' && said({ problem: 'no_release' }) === 'updates.check.refused ', 'no connection and an answer without a release have their own words')
  check(said({ problem: 'not_reached', latest: '0.3.0' }) === 'updates.check.failedKnown 0.3.0' && said({ problem: 'no_release', latest: '0.3.0' }) === 'updates.check.refusedKnown 0.3.0', 'and name the release that is known')
  check(said({ check: 'not_asked' }) === '' && said({ check: 'checking' }) === '' && said({ check: 'done' }) === 'updates.check.current ', 'nothing is said before the first answer')
}
check(windowBadge(status('off', 'unknown')) === 'unknown', 'a development build is unknown')
check(coreBadge({ core: 'c', freshness: 'outdated', matches_window: false, linked: false, method: 'terminal', can_update: true }, 'done') === 'mismatch', 'a core whose protocol is not compatible with the window is a mismatch first')
check(coreBadge({ core: 'c', freshness: 'current', matches_window: true, linked: true, method: 'terminal', can_update: false }, 'done') === 'current', 'a current core')
check(coreBadge(null, 'checking') === 'checking' && coreBadge(null, 'done') === 'unknown', 'no core status yet')

check(windowBadge(status('not_asked', 'unknown')) === 'unknown', 'before the first check nothing is known')

// ---- "Check for updates" (job-3kbw): offered until there is something else to press
check(['not_asked', 'checking', 'failed'].every((c) => checkOffered(status(c, 'unknown'))), 'the check is offered before the first one, while it runs and after a failed one')
check(checkOffered(status('done', 'current')) && checkOffered(status('done', 'newer')), 'and after one that found no update')
check(!checkOffered(status('done', 'outdated')) && !checkOffered(status('off', 'unknown')) && !checkOffered(null), 'not beside an update, and not in a development build')
check(!checkOffered({ ...status('not_asked', 'unknown'), restart: { version: '0.3.0' } }) && !checkOffered({ ...status('not_asked', 'unknown'), busy: true }), 'not beside a restart or a running update')
{
  // Two presses, the second after GitHub failed to answer the first; a press while it asks is not a question.
  let now = status('not_asked', 'unknown')
  const seen = []
  const answers = [() => Promise.reject(new Error('gone')), () => Promise.resolve(status('done', 'current')), () => Promise.resolve(status('done', 'outdated'))]
  let asked = 0
  const deps = { status: () => now, set: (s) => seen.push((now = s).check), check: () => answers[asked++]() }
  const [first, meanwhile] = await Promise.all([askForUpdates(deps), askForUpdates(deps)])
  check(first.check === 'failed' && meanwhile === null && asked === 1, 'a press while the window asks is no second question, and no answer is a failed check')
  check((await askForUpdates(deps)).window.freshness === 'current' && asked === 2, 'the second press asks again')
  check((await askForUpdates(deps)).window.freshness === 'outdated' && asked === 3, 'also after the newest version was found')
  check(seen.join() === 'checking,failed,checking,done,checking,done', `the page says that it asks each time: ${seen}`)
  now = { ...status('done', 'outdated'), latest: '0.3.0' }
  answers.push(() => Promise.reject(new Error('gone')))
  check((await askForUpdates(deps)).latest === '0.3.0' && now.window.freshness === 'outdated' && asked === 4, 'a repeat that fails keeps the release')
  now = status('off', 'unknown')
  check((await askForUpdates(deps)) === null && asked === 4, 'a development build asks nobody')
}

// ---- a core while the newest release is not known
check(olderThan('0.2.9', '0.2.10') && olderThan('0.3.0-rc.1', '0.3.0') && !olderThan('0.3.0', '0.3.0') && !olderThan('0.10.0', '0.9.9') && !olderThan(undefined, '0.3.0'), 'versions are compared by number')
{
  const core = (more) => ({ core: 'c', version: '0.2.8', freshness: 'unknown', matches_window: true, linked: true, method: 'terminal', command: 'x', can_update: false, ...more })
  const offer = (c, asked = 'not_asked') => coreOffer(c, coreBadge(c, asked, '0.2.9'), asked)
  check(coreBadge(core(), 'not_asked', '0.2.9') === 'behind' && offer(core()) === 'update', 'a core older than the window gets its command without a check')
  check(offer(core({ version: '0.2.9' })) === null, 'a core of the window\'s version gets nothing')
  check(offer(core({ matches_window: false, linked: false })) === 'update', 'a core refused as too old gets its command without a check')
  check(offer(core({ matches_window: false, update: 'window', version: '0.4.0' })) === null, 'a core newer than the window has no update of its own')
  check(offer(core({ matches_window: false, method: 'package_file' })) === 'check' && offer(core({ matches_window: false, method: 'package_file' }), 'failed') === 'check', 'an update from the release files waits for a check')
  check(coreOffer(core({ matches_window: false, method: 'package_file' }), 'mismatch', 'failed', '0.3.0') === 'update', 'but not after a failed repeat, when the release is known')
  check(offer(core({ method: 'package' })) === 'check' && offer(core({ matches_window: false, method: 'package' })) === 'update', 'the package of a core that links waits for a check, that of a refused one does not')
  check(offer(core({ method: 'with_window' })) === null && offer(core({ method: 'wizard' })) === 'update', 'with the window: nothing of its own; the core wizard: at once')
}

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
