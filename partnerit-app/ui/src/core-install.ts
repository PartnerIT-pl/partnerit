// Installing partnerit-core on another computer from the registration of a core (CoreInstall.vue,
// src-tauri/src/core_install/mod.rs). This file holds what the page keeps of a run, fed by the window's events:
//   - `core-install-step` `{plan, step, state, rc}`: a step is `running`, `done`, `failed` or `skipped`;
//   - `core-install-output` `{plan, step, line}`: a line of a step's output (step 0: `ssh`'s own messages);
//   - `core-install-sudo-prompt` `{plan, id, host, kind, account}` / `core-install-sudo-prompt-withdrawn` `{plan, id}`:
//     sudo or su asks for a password during the run; the page shows the question in the run's own view;
//   - `core-install-session` `{plan, state: open, width, height}` / `{plan, state: closed}`: the RDP connection of a
//     Windows run is open, so the page may show it (core_install/view.rs);
//   - `core-install-uac` `{plan, step, state, host, account, prompt, limit_s}`: the UAC prompt of an `elevated_uac` run
//     is expected in that session (`waiting`), the elevated installation started (`accepted`, also without a prompt), or
//     the prompt was declined, timed out or failed; `since` is when
//     the page heard of the wait (its countdown counts from it);
//   - `core-install-finished` `{plan, outcome}`: the run's end (the run command answers the same outcome).
// Only the run being watched is kept. Output lines are the computer's own words (never an answer: the window takes the
// typed password out of them before they are sent); the page keeps the end of them and draws it a few times a second
// (install-output.ts). A step that the plan does not have is not kept.
import { noteDeadline } from './question-deadlines'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import { reactive } from 'vue'
import { DRAW_MS, InstallOutput, type OutputLine } from './install-output'
import type { InstallOutcome, InstallSessionEvent, InstallSudoQuestion, InstallUacEvent } from './api'

export type StepState = 'pending' | 'running' | 'done' | 'failed' | 'skipped'

export const installRun = reactive({
  /** The plan whose run is watched, or null. */
  plan: null as string | null,
  steps: {} as Record<number, { state: StepState; rc: number | null }>,
  output: [] as OutputLine[],
  /** Lines dropped from the start because the view keeps only the last ones. */
  dropped: 0,
  sudo: null as InstallSudoQuestion | null,
  /** The run's Windows session while its connection is open: its desktop's size. */
  session: null as { width: number; height: number } | null,
  /** The UAC prompt of the run, with the time the page heard it is up. */
  uac: null as (InstallUacEvent & { since: number }) | null,
  outcome: null as InstallOutcome | null,
})

let known = new Set<number>()
let output = new InstallOutput()
let drawing = 0
function draw(): void {
  window.clearTimeout(drawing)
  drawing = 0
  installRun.output = output.shown()
  installRun.dropped = output.dropped
}

/** Starts watching the run of `plan`, whose steps are `steps`: what an earlier run left is forgotten. */
export function watchRun(plan: string, steps: number[] = []): void {
  known = new Set(steps)
  output = new InstallOutput()
  window.clearTimeout(drawing)
  drawing = 0
  installRun.plan = plan
  installRun.steps = {}
  installRun.output = []
  installRun.dropped = 0
  installRun.sudo = null
  installRun.session = null
  installRun.uac = null
  installRun.outcome = null
}

/** Stops watching (the view went back to the plan or left). */
export function forgetRun(): void {
  watchRun('')
  installRun.plan = null
}

/** Subscribes to the run's events; the returned function unsubscribes. */
export async function listenInstall(): Promise<() => void> {
  const offs: UnlistenFn[] = []
  const mine = (p: { plan: string }) => installRun.plan !== null && p.plan === installRun.plan
  offs.push(
    await listen<{ plan: string; step: number; state: StepState; rc: number | null }>('core-install-step', ({ payload: p }) => {
      if (!mine(p) || !known.has(p.step)) return
      const now = installRun.steps[p.step]
      if (now?.state !== p.state || now.rc !== (p.rc ?? null)) installRun.steps[p.step] = { state: p.state, rc: p.rc ?? null }
    }),
  )
  offs.push(
    await listen<{ plan: string; step: number; line: string }>('core-install-output', ({ payload: p }) => {
      if (!mine(p)) return
      output.add(p.step, p.line)
      drawing ||= window.setTimeout(draw, DRAW_MS)
    }),
  )
  offs.push(
    await listen<InstallSudoQuestion>('core-install-sudo-prompt', ({ payload: p }) => {
      if (mine(p)) {
        noteDeadline('sudo', p.plan, p)
        installRun.sudo = p
      }
    }),
  )
  offs.push(
    await listen<{ plan: string; id: number }>('core-install-sudo-prompt-withdrawn', ({ payload: p }) => {
      if (mine(p) && installRun.sudo?.id === p.id) installRun.sudo = null
    }),
  )
  offs.push(
    await listen<InstallSessionEvent>('core-install-session', ({ payload: p }) => {
      if (mine(p)) installRun.session = p.state === 'open' ? { width: p.width, height: p.height } : null
    }),
  )
  offs.push(
    await listen<InstallUacEvent>('core-install-uac', ({ payload: p }) => {
      if (!mine(p)) return
      // A later state of the same wait keeps the time it started.
      const since = p.state === 'waiting' || !installRun.uac ? Date.now() : installRun.uac.since
      installRun.uac = { ...p, since }
    }),
  )
  offs.push(
    await listen<{ plan: string; outcome: InstallOutcome }>('core-install-finished', ({ payload: p }) => {
      if (mine(p)) {
        draw()
        installRun.outcome = p.outcome
        installRun.sudo = null
      }
    }),
  )
  return () => offs.forEach((off) => off())
}

/**
 * The computer of an SSH destination as the probe takes it: `[ssh://][account@]host[:port]`, with `Port=` and `User=`
 * among the options (as ssh_config, either case). Null when the host is not one the probe accepts (probe.rs
 * `valid_host`): the core is then added without the check, as before.
 */
export function sshTarget(destination: string, options: string[]): { host: string; user?: string; port?: number } | null {
  let d = destination.trim()
  let port: number | undefined
  const url = d.startsWith('ssh://')
  if (url) d = d.slice(6)
  const at = d.lastIndexOf('@')
  let user = at >= 0 ? d.slice(0, at) : undefined
  let host = at >= 0 ? d.slice(at + 1) : d
  if (url) {
    const m = /^(\[[^\]]+\]|[^:]+)(?::(\d{1,5}))?$/.exec(host)
    if (!m) return null
    host = m[1]
    if (m[2]) port = Number(m[2])
  }
  for (const o of options) {
    const m = /^(\w+)\s*=\s*(.+)$/.exec(o.trim())
    if (!m) continue
    const key = m[1].toLowerCase()
    if (key === 'port' && /^\d{1,5}$/.test(m[2].trim())) port ??= Number(m[2].trim())
    if (key === 'user') user ??= m[2].trim()
  }
  const validHost = host.length > 0 && host.length <= 253 && !host.startsWith('-') && /^[A-Za-z0-9._:[\]%-]+$/.test(host)
  const validUser = (u: string) => u.length > 0 && u.length <= 104 && !u.startsWith('-') && !/[\s\p{Cc}@'"]/u.test(u)
  if (!validHost || (user !== undefined && !validUser(user)) || (port !== undefined && (port < 1 || port > 65535))) return null
  return { host, ...(user ? { user } : {}), ...(port ? { port } : {}) }
}
