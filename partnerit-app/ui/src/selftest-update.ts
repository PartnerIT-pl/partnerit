// The window self-test's update cases (job-0ryh), kept apart from selftest.ts, which only dispatches to them. The script
// tests/e2e-update.sh drives them without a server or a container: it plays the package manager and the package's
// scriptlet on copies of the window and the core in a private directory.
//   core-replaced  the core's program is replaced on disk and the running core is asked to stop, as an upgrade of
//                  partnerit-core does. The window says that it links again, never that the core stopped or failed, keeps
//                  answering, and links the new core once.
//   update-terminal  the window's update is a command for a terminal: the page asks for it as the dialog does, the script
//                  plays the package manager, and the window restarts by itself.
//   update-outside the package is upgraded without the window: the status names the installed version, and the window
//                  restarts when the person asks for it in the status bar.
//   update-after   the window that the update started: it opens the workspace on the core that runs.
// The two update cases end with the window's own exit, so their first window has no report: the script checks the rest.
import { invoke } from '@tauri-apps/api/core'
import { api, type CoreLinkState } from './api'
import { app } from './state'
import { onUpdateStatus, updatesApi } from './update-actions'
import type { UpdateStatus } from './updates'
import { approve } from './selftest-press'

/** What selftest.ts lends the cases. */
export interface UpdateKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
  terminalRuns: (marker: string) => Promise<string>
  /** In a workspace that is open already. */
  furtherTerminalRuns: (marker: string) => Promise<string>
}

const linkText = (s: CoreLinkState | undefined): string => (!s ? 'unknown' : s.state === 'failed' ? `failed ${s.code}${s.reconnect ? ' (linking again)' : ''}` : s.state)

/** Samples what the person sees and how long the window takes to answer, until `stop`. */
function watchWindow() {
  const seen: { ms: number; link: string; failedScreen: boolean }[] = []
  const t0 = performance.now()
  let slowest = 0
  let last = t0
  let gap = 0
  let on = true
  const sample = () => {
    if (!on) return
    const now = performance.now()
    gap = Math.max(gap, now - last)
    last = now
    const link = linkText(app.state?.core)
    const failedScreen = Boolean(document.querySelector('[data-testid=core-link-failed]'))
    const before = seen[seen.length - 1]
    if (!before || before.link !== link || before.failedScreen !== failedScreen) seen.push({ ms: Math.round(now - t0), link, failedScreen })
    setTimeout(sample, 20)
  }
  const ask = async () => {
    while (on) {
      const asked = performance.now()
      await api.appState()
      slowest = Math.max(slowest, performance.now() - asked)
      await new Promise((r) => setTimeout(r, 50))
    }
  }
  sample()
  void ask()
  return {
    seen,
    stop: () => {
      on = false
      return { slowestAnswerMs: Math.round(slowest), longestPageGapMs: Math.round(gap) }
    },
  }
}

export async function coreReplacedCase(k: UpdateKit): Promise<void> {
  const { step, waitFor, report } = k
  await step('the workspace opens and a terminal of the first core runs', async () => {
    await k.workspaceOpens()
    return k.terminalRuns('BEFORE')
  })
  const watch = watchWindow()
  await step('the replaced core is linked again by the window itself', async () => {
    await invoke('selftest_signal', { name: 'replace' }) // the script replaces the program and stops the old core now
    try {
      // The core's instance names its data, which stays: a new process is a link that came back after a break (the script
      // counts the processes).
      await waitFor('the link to break and to come back', () => watch.seen.length > 2 && watch.seen[watch.seen.length - 1].link === 'linked', 60000)
      return `after ${watch.seen[watch.seen.length - 1].ms - watch.seen[1].ms} ms`
    } finally {
      report.timeline = watch.seen
      report.answers = watch.stop()
    }
  })
  await step('meanwhile the window kept answering and never said that the core stopped or failed', async () => {
    const { slowestAnswerMs, longestPageGapMs } = report.answers as { slowestAnswerMs: number; longestPageGapMs: number }
    const wrong = watch.seen.filter((s) => s.failedScreen || (s.link.startsWith('failed') && !s.link.endsWith('(linking again)')))
    if (wrong.length) throw new Error(`the window showed ${JSON.stringify(wrong)}`)
    if (slowestAnswerMs > 1000 || longestPageGapMs > 1000) throw new Error(`the window answered after ${slowestAnswerMs} ms, the page stood still for ${longestPageGapMs} ms`)
    return watch.seen.map((s) => `${s.ms} ms: ${s.link}`).join(', ')
  })
  await step('the workspace stayed, and a terminal of the new core runs in it', () => k.furtherTerminalRuns('AFTER'))
}

/** The first window of the update cases ends by itself; until then its page only waits (Rust's watchdog has the limit). */
const untilTheEnd = () => new Promise<never>(() => {})

async function outdated(k: UpdateKit): Promise<UpdateStatus> {
  await updatesApi.check()
  for (let i = 0; i < 100; i++) {
    const s = await updatesApi.status()
    if (s.check === 'done' && s.window.freshness === 'outdated') return s
    await new Promise((r) => setTimeout(r, 200))
  }
  k.report.status = await updatesApi.status()
  throw new Error(`the window knows no newer release: ${JSON.stringify(k.report.status)}`)
}

export async function updateTerminalCase(k: UpdateKit): Promise<void> {
  await k.step('the workspace opens', k.workspaceOpens)
  await k.step('the update is a command for a terminal, and the window restarts after it', async () => {
    const s = await outdated(k)
    const plan = await updatesApi.plan()
    if (s.window.method !== 'terminal' || !plan.restarts) throw new Error(JSON.stringify({ s, plan }))
    const started = await updatesApi.startWindow()
    if (started.started !== 'terminal' || started.tab_core !== 'local') throw new Error(JSON.stringify(started))
    await invoke('selftest_signal', { name: 'typed' })
    await untilTheEnd()
  })
}

export async function updateOutsideCase(k: UpdateKit): Promise<void> {
  await k.step('the workspace opens', k.workspaceOpens)
  await k.step('the status offers a restart, which the window does when asked', async () => {
    const s = await outdated(k)
    if (s.restart) throw new Error(`a restart is offered before the upgrade: ${JSON.stringify(s.restart)}`)
    let told: UpdateStatus | null = null
    await onUpdateStatus((n) => (told = n))
    await invoke('selftest_signal', { name: 'ready' })
    const now = await k.waitFor('the status with the installed version', () => (told as UpdateStatus | null)?.restart && told, 40000)
    if ((now as UpdateStatus).restart?.version !== '99.0.0') throw new Error(JSON.stringify(now))
    // It stays until it is asked: a window that restarted by itself would not get to the signal.
    await new Promise((r) => setTimeout(r, 8000))
    await invoke('selftest_signal', { name: 'asked' })
    // As the person does it: the button of the status bar, then its question. The page calls `update_window_restart`.
    const element = (testid: string, state = '') => document.querySelector<HTMLElement>(`[data-testid=${testid}]${state}`)
    ;(await k.waitFor('the restart in the status bar', () => element('update-window', '[data-state=restart]'))).click()
    await approve(await k.waitFor('the question before the restart', () => element('update-restart-ok')))
    await untilTheEnd()
  })
}

export async function updateAfterCase(k: UpdateKit): Promise<void> {
  await k.step('the new window opens the workspace', k.workspaceOpens)
  await k.step('a terminal runs', () => k.terminalRuns('AFTER'))
}
