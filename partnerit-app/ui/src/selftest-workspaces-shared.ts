// The window self-test's cases of one tree of workspaces in two windows (job-8k2v). A core holds one window, so two windows of
// one organisation are two cores: each with its own data directory and its own person, against the same server. Free, with the
// stand-in Claude Code and the sshd container. The cores ask the server for the tree every few seconds instead of every ten
// minutes (`refresh` of `--test-login-tuning`, partnerit-core/src/test_driver.rs).
//
// The window of "workspaces-shared" makes the tree and works in it; at its signal ws-shared the script starts the window of
// "workspaces-peer", another person. From then on the two only wait for what the other one did to arrive in their own page:
//   peer:   the whole tree is there; the container's host is attached to the system the first window put it in, and the system
//           comes with its workspace; "Shared B" is renamed.
//   shared: the new name is there; the system is moved to a new workspace "Client C".
//   peer:   the system is there now; "Shared A", in which an agent of the first window works, is deleted.
//   shared: the person is told that it was deleted, the filter shows everything, its content is one level up; the agent sees
//           what it saw, and the question still comes before it connects to the host of another workspace.
// The script counts the connections in the container's log between ws-shared-asked, ws-shared-refused and ws-shared-allowed.
import { invoke } from '@tauri-apps/api/core'
import { api } from './api'
import { approve } from './selftest-press'
import { pressInRowMenu } from './selftest-menu'
import { byId, choose, fill, item, scopeSteps, signal, sleep, systems, textOf, unassigned, visible, workspaces, type CallResult, type ScopeKit, type ScopeTab } from './selftest-scope-kit'
import { agentOf, services } from './services'
import { closeTab } from './workspace'
import { scope } from './workspace-scope'

const SYSTEM = { a: 'Mail alpha', p: 'Mail production', b: 'Ledger bravo' }
const PREFIX = { a: 'shalpha', p: 'shprod', b: 'shbravo' }
// Names of this case alone: the organisation keeps the workspaces of the cases before it, and their tree arrives here too.
const A = 'Shared A'
const B = 'Shared B'
const PRODUCTION = 'Shared production'
const RENAMED = 'Shared Bravo'
const LAST = 'Shared C'

interface Target {
  target: string
  port: number
  password: string
}
/** The names of the case's tree as the page has it: what the filters, the choices and the dialog show. */
const shownPaths = () => scope.rows.filter((r) => r.name.startsWith('Shared ')).map((r) => r.path.join(' / ')).sort().join(', ')
const okOf = (r: CallResult, what: string): string => {
  if (r.is_error) throw new Error(`${what} failed: ${r.text.slice(0, 400)}`)
  return r.text
}

function parts(k: ScopeKit) {
  const { waitFor } = k
  const s = scopeSteps(k)
  /** Waits for what the other window did. */
  const arrives = (what: string, paths: string[]) =>
    waitFor(what, () => shownPaths() === [...paths].sort().join(', '), 60000).catch(() => {
      throw new Error(`${what}: the page has "${shownPaths()}", expected "${[...paths].sort().join(', ')}"`)
    })
  async function openWorkspaces(): Promise<void> {
    await s.openView('kb')
    visible('kb-back')?.click()
    ;(await waitFor('the way to the workspaces', () => visible('kb-workspaces'), 10000)).click()
    await waitFor('the dialog', () => byId('workspaces-dialog')?.dataset.step, 5000)
  }
  async function closeWorkspaces(): Promise<void> {
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
  }
  async function connectFree(ssh: Target): Promise<void> {
    let done = false
    const pending = k.call('tmux_ssh_connect', { target: ssh.target, port: ssh.port }).finally(() => (done = true))
    pending.catch(() => undefined)
    await s.answerSsh(ssh.password, () => done)
    okOf(await pending, 'the connect')
    okOf(await k.call('tmux_ssh_disconnect', {}), 'the disconnect')
  }
  async function hostQuestion(host: string): Promise<void> {
    await s.showPage('host', host)
    ;(await waitFor('the button to choose a system', () => visible('kb-choose-system'), 5000)).click()
    await waitFor('the question', () => byId('host-dialog'), 5000)
    await waitFor('the answer of the server', () => !['', 'looking'].includes(byId('host-dialog')?.dataset.lookup ?? ''), 20000)
  }
  return { s, arrives, openWorkspaces, closeWorkspaces, connectFree, hostQuestion }
}

export async function workspacesSharedCase(k: ScopeKit): Promise<void> {
  const { step, waitFor } = k
  const { s, arrives, openWorkspaces, closeWorkspaces, connectFree, hostQuestion } = parts(k)
  const ssh = await invoke<Target>('selftest_ssh_target')
  const id = { wa: '', wb: '', wp: '', a: '', p: '', b: '', host: '' }
  const result: Record<string, unknown> = { ids: id }
  k.report.workspaces_shared = result
  let agent!: ScopeTab
  const ask = () => visible('connect-ask')

  await step('a tree with systems, the container\'s host in the system of Shared B, and an agent in Shared A', async () => {
    await k.workspaceOpens()
    const workdir = await k.workdir()
    await connectFree(ssh)
    id.host = (await unassigned()).find((h) => (h.address ?? '').endsWith(`:${ssh.port}`))?.host_id ?? ''
    if (!id.host) throw new Error('the container\'s host is not in the registry')
    await openWorkspaces()
    id.wa = await s.addWorkspace(A)
    id.wb = await s.addWorkspace(B)
    id.wp = await s.addWorkspace(PRODUCTION, id.wa)
    await closeWorkspaces()
    id.a = await s.addSystem(SYSTEM.a, PREFIX.a, id.wa)
    id.p = await s.addSystem(SYSTEM.p, PREFIX.p, id.wp)
    id.b = await s.addSystem(SYSTEM.b, PREFIX.b, id.wb)
    await hostQuestion(id.host)
    ;(await waitFor('the choice of an existing system', () => byId('host-choice-existing'), 10000)).click()
    choose('host-system-existing', id.b)
    byId('host-submit')!.click()
    await waitFor('the question to close', () => !byId('host-dialog'), 10000)
    await s.showPage('system', id.b)
    visible('kb-back')?.click()
    choose('workspace-filter-kb', id.wa)
    agent = await s.startIn(id.wa, `${workdir}/a`)
    await signal('ws-shared')
    return shownPaths()
  })

  await step('the name the other person gave a workspace arrives, without a restart and without a notice', async () => {
    await arrives('the new name', [A, `${A} / ${PRODUCTION}`, RENAMED])
    if (scope.gone || byId('toast-workspace-gone')) throw new Error('a new name is told as a deletion')
    if (agentOf(agent.session.id)?.workspace?.name !== A) throw new Error('the agent is shown in another workspace')
    await openWorkspaces()
    const row = textOf(item('workspace-row', id.wb))
    if (!row.includes(RENAMED)) throw new Error(`the dialog shows "${row}"`)
    await s.addWorkspace(LAST)
    await closeWorkspaces()
    choose('workspace-filter-kb', '')
    await s.showPage('system', id.b)
    pressInRowMenu(byId('kb-detail')!.querySelector<HTMLElement>('.kb-detail-head'), 'kb-move-workspace')
    await waitFor('the form that moves it', () => byId('workspace-move'), 5000)
    choose('workspace-move-to', scope.rows.find((r) => r.name === LAST)!.id)
    await approve(byId('workspace-move-ok'))
    await waitFor('the form to close', () => !byId('workspace-move'), 10000)
    visible('kb-back')?.click()
    choose('workspace-filter-kb', id.wa)
    return row
  })

  await step('Shared A, deleted by the other person while an agent works in it: the person is told, the filter shows everything, the content is one level up', async () => {
    await arrives('the tree without Shared A', [PRODUCTION, RENAMED, LAST])
    const told = textOf(await waitFor('the notice', () => byId('toast-workspace-gone'), 5000))
    if (!told.includes(A)) throw new Error(`the notice says "${told}"`)
    await waitFor('the filter at All workspaces', () => document.querySelector<HTMLElement>('[data-testid=workspace-filter][data-view=kb]')?.dataset.workspace === 'all', 5000)
    const rows = await systems()
    const at = (x: string) => rows.find((r) => r.id === x)?.workspace ?? null
    if (at(id.a) !== null || at(id.p) !== id.wp) throw new Error(`the systems are in ${[at(id.a), at(id.p)]}`)
    result.agent_after = agentOf(agent.session.id)?.workspace ?? null
    return told
  })

  await step('the agent of the deleted workspace sees what it saw, and nothing of the other systems', async () => {
    for (const p of [PREFIX.a, PREFIX.p]) okOf(await s.agentCall(agent, 'kb_system', { system: p }), `kb_system of ${p}`)
    const r = await s.agentCall(agent, 'kb_system', { system: PREFIX.b })
    if (!r.is_error) throw new Error('the agent sees the system of the other workspace')
    const status = okOf(await s.agentCall(agent, 'partnerit_status', {}), 'partnerit_status')
    if (status.includes(RENAMED) || status.includes(LAST)) throw new Error(`partnerit_status names another workspace: ${status.slice(0, 300)}`)
    return status.slice(0, 300)
  })

  await step('the question still comes before its connection to the host outside; Refuse connects nothing', async () => {
    const pending = s.agentCall(agent, 'tmux_ssh_connect', { target: ssh.target, port: ssh.port }, 120000)
    pending.catch(() => undefined)
    // The Systems view is in front; Answer of the notification leads to the question over the terminal of its agent.
    ;(await waitFor('the notification', () => byId('toast-connect-ask-answer'), 20000)).click()
    const q = await waitFor('the question', ask, 20000)
    result.question = textOf(q)
    result.question_agent_in = textOf(q.querySelector('[data-testid=outside-agent-workspace]'))
    if (!textOf(q).includes(LAST) || !textOf(q).includes(SYSTEM.b)) throw new Error(`the question reads "${textOf(q)}"`)
    await sleep(1500)
    if (byId('prompt-dialog') || services.sessions.some((x) => x.kind === 'ssh')) throw new Error('ssh started before the answer')
    await signal('ws-shared-asked')
    await sleep(1500)
    q.querySelector<HTMLElement>('[data-testid=connect-ask-refuse]')!.click()
    const r = await pending
    if (!r.is_error || !r.text.includes('outside_workspace')) throw new Error(`the refused connect answered: ${r.text.slice(0, 300)}`)
    await sleep(1000)
    await signal('ws-shared-refused')
    await sleep(1500)
    return textOf(q)
  })

  await step('Allow, a minute later, connects it', async () => {
    // The core asks again a minute after the first refusal (workspace_gate.rs, REFUSED_FOR).
    await sleep(61000)
    let done = false
    const pending = s.agentCall(agent, 'tmux_ssh_connect', { target: ssh.target, port: ssh.port }, 120000).finally(() => (done = true))
    pending.catch(() => undefined)
    const q = await waitFor('the question again', ask, 20000)
    await approve(q.querySelector<HTMLElement>('[data-testid=connect-ask-allow]'))
    await s.answerSsh(ssh.password, () => done)
    okOf(await pending, 'the allowed connect')
    const run = okOf(await s.agentCall(agent, 'tmux_ssh_run', { command: 'echo WS_$((6*7))' }), 'the command')
    if (!run.includes('WS_42')) throw new Error(`the command answered ${run.slice(0, 200)}`)
    okOf(await s.agentCall(agent, 'tmux_ssh_disconnect', {}), 'the disconnect')
    await signal('ws-shared-allowed')
    await sleep(1500)
    await closeTab(agent.key)
  })

  await step('the line that says where the agent of a deleted workspace works is not empty', async () => {
    const where = String(result.question_agent_in ?? '')
    if (!where) throw new Error(`the question names no place for the agent: "${result.question}"`)
    return where
  })
}

export async function workspacesPeerCase(k: ScopeKit): Promise<void> {
  const { step, waitFor, waitForAsync } = k
  const { s, arrives, openWorkspaces, closeWorkspaces, connectFree, hostQuestion } = parts(k)
  const ssh = await invoke<Target>('selftest_ssh_target')
  let system = ''

  await step('the tree of the other window arrives in this one', async () => {
    await k.workspaceOpens()
    await k.workdir()
    await arrives('the tree', [A, `${A} / ${PRODUCTION}`, B])
    if (!(await workspaces()).shared) throw new Error('the window does not say that the server keeps the workspaces')
    return shownPaths()
  })

  await step('the container\'s host is attached to the system of the other window, which comes with its workspace', async () => {
    await connectFree(ssh)
    const host = (await unassigned()).find((h) => (h.address ?? '').endsWith(`:${ssh.port}`))
    if (!host) throw new Error('the container\'s host is not in the registry')
    // The server knows the host once the other core has sent it.
    await hostQuestion(host.host_id)
    for (let i = 0; i < 10 && !byId('host-choice-attach-0'); i++) {
      byId('host-later')!.click()
      await waitFor('the question to close', () => !byId('host-dialog'), 5000)
      await sleep(3000)
      await hostQuestion(host.host_id)
    }
    const offered = textOf(await waitFor('the system of the other window', () => byId('host-candidate'), 10000))
    ;(byId('host-choice-attach-0') as HTMLInputElement).click()
    byId('host-submit')!.click()
    ;(await waitFor('the report', () => {
      if (byId('host-dialog-problem')) throw new Error(textOf(byId('host-dialog-problem')))
      return byId('attach-report-close')
    }, 30000)).click()
    const row = (await systems()).find((x) => x.name === SYSTEM.b)
    if (!row) throw new Error('the registry has no such system')
    system = row.id
    const place = scope.rows.find((r) => r.id === row.workspace)?.name
    if (place !== B) throw new Error(`the system is in ${place ?? row.workspace ?? 'no workspace'}`)
    return offered
  })

  await step('Shared B gets another name here', async () => {
    await openWorkspaces()
    pressInRowMenu(item('workspace-row', scope.rows.find((r) => r.name === B)!.id), 'workspace-edit')
    await waitFor('the form', () => byId('workspace-form')?.dataset.edit === 'true', 5000)
    fill('workspace-form-name', RENAMED)
    byId('workspace-form-save')!.click()
    await waitFor('the tree', () => byId('workspaces-dialog')?.dataset.step === 'tree', 10000)
    await closeWorkspaces()
  })

  await step('the system moved in the other window is in its new workspace here', async () => {
    await arrives('the workspace made there', [A, `${A} / ${PRODUCTION}`, RENAMED, LAST])
    const at = await waitForAsync('the system in it', async () => {
      const place = (await systems()).find((x) => x.id === system)?.workspace
      return scope.rows.find((r) => r.id === place)?.name === LAST ? place : null
    }, 60000)
    await s.showPage('system', system)
    await waitFor('the new workspace on its page', () => textOf(byId('kb-workspace')).includes(LAST), 10000)
    return String(at)
  })

  await step('Shared A is deleted here, where nobody sees the agent of the other window', async () => {
    await openWorkspaces()
    pressInRowMenu(item('workspace-row', scope.rows.find((r) => r.name === A)!.id), 'workspace-delete')
    const what = textOf(await waitFor('the preview', () => byId('workspace-delete-what'), 10000))
    await approve(byId('workspace-delete-ok'))
    await waitFor('the tree without it', () => byId('workspaces-dialog')?.dataset.step === 'tree' && !scope.rows.some((r) => r.name === A), 10000)
    await closeWorkspaces()
    if (scope.gone || byId('toast-workspace-gone')) throw new Error('the person\'s own deletion is told as someone else\'s')
    // The window's end stops its core: the change has to be sent before.
    await waitForAsync('everything to be sent', async () => {
      const now = await api.syncStatus()
      return now.pending === 0 && now.state === 'up_to_date'
    }, 30000)
    await sleep(3000)
    return what
  })
}
