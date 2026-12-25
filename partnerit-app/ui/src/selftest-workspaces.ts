// The window self-test's case of workspaces (job-xg9w), kept apart from selftest.ts, which only dispatches to it. Started
// with the stored login, free (no model call), against the sshd container of tests/sshd and with the stand-in Claude Code of
// tests/window/stand-in as the agent (selftest-scope-kit.ts). It drives the real window and the real core:
//   1. An agent without a workspace connects, so the container's host is in the registry. The person makes the workspaces
//      "Client A" and "Client B" and "Production" inside the first, a system in each, one system in none, places the container's
//      host in the system of "Client B", and adds a host without a system to "Client A".
//   2. The person starts an agent in "Client A". Its tools show only that part, and a name from outside gets the words of a
//      name that does not exist.
//   3. The agent connects to the container, which belongs to "Client B": the window asks before anything reaches the container
//      (the script counts the connections in the container's log at the signals ws-asked, ws-refused, ws-allowed and
//      ws-again). Refuse refuses; Allow connects; the next connect asks nothing. An agent without a workspace is never asked.
//   4. The workspace filter of each view narrows Systems, Issues, Audit and Incidents, and "All workspaces" brings
//      everything back. The top bar has no workspace control.
//   5. "Client A" is deleted while its agent runs: the preview names what moves, the content is one level up, and the agent
//      sees what it saw before.
//   Then a host with a note goes to a new system of the same name and prefix in another workspace.
// What the page shows is compared with what the core answers; the script reads the audit log afterwards.
import { approve } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import { api, type AuditPage, type AuditRecord } from './api'
import { agentOf, services } from './services'
import { pressInRowMenu, pressTool } from './selftest-menu'
import { byId, choose, fakeToken, item, scopeSteps, shown, signal, sleep, systems, textOf, unassigned, visible, workspaces, type CallResult, type ScopeKit, type ScopeTab } from './selftest-scope-kit'
import { closeTab } from './workspace'
import { scope } from './workspace-scope'

// Words that stand only in what belongs to one side, so that a leak is found wherever it is.
const A_WORD = 'quokkaalpha'
const P_WORD = 'quokkaprod'
const B_WORD = 'quokkabravo'
const FREE_WORD = 'quokkaloose'
const SYSTEM = { a: 'Shop alpha', p: 'Shop production', b: 'Billing bravo', free: 'Loose ends' }
const PREFIX = { a: 'wsalpha', p: 'wsprod', b: 'wsbravo', free: 'wsloose' }
const HOST_A = 'web-alpha-01.example.invalid'
const HOST_MOVED = 'db-bravo-02.example.invalid'

export async function workspacesCase(k: ScopeKit): Promise<void> {
  const { step, call, waitFor, waitForAsync } = k
  const s = scopeSteps(k)
  const ssh = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
  const id: Record<'wa' | 'wb' | 'wp' | 'a' | 'b' | 'p' | 'free' | 'host' | 'hostA', string> = { wa: '', wb: '', wp: '', a: '', b: '', p: '', free: '', host: '', hostA: '' }
  const result: Record<string, unknown> = { ids: id }
  k.report.workspaces = result
  let workdir = ''
  let agent!: ScopeTab
  let hostShort = ''

  const ok = (r: CallResult, what: string): string => {
    if (r.is_error) throw new Error(`${what} failed: ${r.text.slice(0, 400)}`)
    return r.text
  }
  /** Nothing of what is outside "Client A" may be in a text that the agent got. */
  const outsideWords = () => [B_WORD, FREE_WORD, SYSTEM.b, SYSTEM.free, PREFIX.b, PREFIX.free, 'Client B', id.b, id.free, id.wb].filter(Boolean)
  const noLeak = (text: string, what: string, given = '') => {
    const found = outsideWords().filter((w) => w !== given && text.includes(w))
    if (found.length) throw new Error(`${what} tells the agent of ${found.join(', ')}: ${text.slice(0, 400)}`)
  }
  const connect = (by: 'agent' | 'none') => (by === 'agent' ? s.agentCall(agent, 'tmux_ssh_connect', { target: ssh.target, port: ssh.port }, 120000) : call('tmux_ssh_connect', { target: ssh.target, port: ssh.port }))
  /** Tells the script that a moment has come, and leaves it the time to read the container's log before the next step. */
  const moment = async (name: string) => {
    await signal(name)
    await sleep(2000)
  }
  const ask = () => visible('connect-ask')
  /** The connect to its end, answering ssh; the question about the workspace must not come. */
  async function connectUnasked(by: 'agent' | 'none'): Promise<string> {
    let done = false
    let asked = false
    const watch = window.setInterval(() => (asked ||= Boolean(ask())), 50)
    const pending = connect(by).finally(() => (done = true))
    pending.catch(() => undefined)
    const questions = await s.answerSsh(ssh.password, () => done)
    const r = await pending
    clearInterval(watch)
    if (asked) throw new Error('the window asked about the workspace')
    ok(r, 'the connect')
    return questions.join(', ') || 'none'
  }

  await step('the workspace opens from the stored login; without workspaces no view has a workspace filter', async () => {
    await k.workspaceOpens()
    workdir = await k.workdir()
    const list = await workspaces()
    if (list.workspaces.length) throw new Error(`the core has ${list.workspaces.length} workspaces`)
    if (document.querySelector('[data-testid=workspace-filter]')) throw new Error('a workspace filter is there without workspaces')
    return 'none yet'
  })

  await step('an agent without a workspace connects to the container: its host is recorded', async () => {
    const questions = await connectUnasked('none')
    const host = (await unassigned()).find((h) => (h.address ?? '').endsWith(`:${ssh.port}`))
    if (!host) throw new Error('the host is not in the registry')
    id.host = host.host_id
    hostShort = host.short_id
    return `${hostShort}; ssh asked: ${questions}`
  })

  await step('the first workspace from the Systems view, a second one, and one inside the first', async () => {
    await s.openView('kb')
    ;(await waitFor('the way to the first workspace', () => visible('kb-workspaces'), 10000)).click()
    await waitFor('the form of the first workspace', () => byId('workspaces-dialog')?.dataset.step === 'form', 5000)
    id.wa = await s.addWorkspace('Client A')
    id.wb = await s.addWorkspace('Client B')
    id.wp = await s.addWorkspace('Production', id.wa)
    // A name that is taken beside it is refused, and nothing is made.
    byId('workspace-add')!.click()
    await waitFor('the form', () => byId('workspace-form'), 5000)
    ;(byId('workspace-form-name') as HTMLInputElement).value = 'client a'
    byId('workspace-form-name')!.dispatchEvent(new Event('input', { bubbles: true }))
    byId('workspace-form-save')!.click()
    const refused = textOf(await waitFor('the name to be refused', () => byId('workspace-form-name-error'), 5000))
    byId('workspace-form-cancel')!.click()
    await waitFor('the tree', () => byId('workspaces-dialog')?.dataset.step === 'tree', 5000)
    const rows = [...document.querySelectorAll<HTMLElement>('[data-testid=workspace-row]')].map((r) => r.dataset.id)
    if (rows.join() !== [id.wa, id.wp, id.wb].join()) throw new Error(`the tree shows ${rows.length} workspaces in another order`)
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
    await waitFor('the workspace filter of Systems', () => visible('workspace-filter-kb'), 5000)
    if (byId('workspace-switch') || document.querySelector('.toolbar [data-testid=workspace-filter]')) throw new Error('the top bar has a workspace control')
    if ((await workspaces()).workspaces.length !== 3) throw new Error('the core does not have three workspaces')
    return `Client A, Client A / Production, Client B; a taken name: "${refused}"`
  })

  await step('a system in each workspace and one in none; a system is moved to its workspace on its page', async () => {
    id.a = await s.addSystem(SYSTEM.a, PREFIX.a, id.wa)
    id.p = await s.addSystem(SYSTEM.p, PREFIX.p, id.wp)
    id.free = await s.addSystem(SYSTEM.free, PREFIX.free, '')
    id.b = await s.addSystem(SYSTEM.b, PREFIX.b, '')
    await s.showPage('system', id.b)
    pressInRowMenu(byId('kb-detail')!.querySelector<HTMLElement>('.kb-detail-head'), 'kb-move-workspace')
    await waitFor('the form that moves it', () => byId('workspace-move'), 5000)
    choose('workspace-move-to', id.wb)
    await approve(byId('workspace-move-ok'))
    await waitFor('the form to close', () => !byId('workspace-move'), 10000)
    if ((await systems()).find((x) => x.id === id.b)?.workspace !== id.wb) throw new Error('the registry did not move the system')
    const place = await waitFor('the workspace on the page', () => (textOf(byId('kb-workspace')).includes('Client B') ? textOf(byId('kb-workspace')) : null), 5000)
    return `"${place}"`
  })

  await step('the container\'s host goes into the system of Client B and follows it; a host without a system goes into Client A', async () => {
    await s.showPage('host', id.host)
    ;(await waitFor('the button to choose a system', () => visible('kb-choose-system'), 5000)).click()
    await waitFor('the question', () => byId('host-dialog'), 5000)
    await waitFor('the answer of the server', () => !['', 'looking'].includes(byId('host-dialog')?.dataset.lookup ?? ''), 20000)
    // The lookup may be known before the workstation's own systems are read (a host that waits brings its answer along):
    // the choices appear when they are.
    ;(await waitFor('the choice of an existing system', () => byId('host-choice-existing'), 10000)).click()
    choose('host-system-existing', id.b)
    byId('host-submit')!.click()
    await waitFor('the question to close', () => !byId('host-dialog'), 10000)
    const host = (await systems()).find((x) => x.id === id.b)?.hosts.find((h) => h.host_id === id.host)
    if (host?.workspaces?.join() !== id.wb) throw new Error(`the host is in the workspaces ${JSON.stringify(host?.workspaces)}`)
    const added = await s.addHost(HOST_A, { workspace: id.wa })
    id.hostA = added.host_id
    if (added.own_workspace !== id.wa || added.system_ids.length) throw new Error(`the host without a system is in ${added.own_workspace}`)
    return `${hostShort} in ${SYSTEM.b}; ${HOST_A} in Client A`
  })

  await step('notes and issues on each side, written by the agent without a workspace, and an incident on the host of Client B', async () => {
    for (const [prefix, word] of [[PREFIX.a, A_WORD], [PREFIX.p, P_WORD], [PREFIX.b, B_WORD], [PREFIX.free, FREE_WORD]] as const) {
      ok(await call('kb_note', { system: prefix, kind: 'observation', text: `The word of this side is ${word}.`, basis: 'Written by the window self-test.' }), 'kb_note')
      ok(await call('bd', { system: prefix, args: ['create', `--title=Issue ${word}`, '--type=task', '--priority=2'] }), 'bd create')
    }
    const r = await call('tmux_ssh_run', { command: `echo ${fakeToken('workspaceB')}` })
    if (r.is_error) throw new Error('the command with the fake secret did not run')
    await waitFor('the count on Incidents', () => textOf(byId('bar-incidents-count')) === '1', 15000)
    const list = await api.incidentsList('open')
    if (list.incidents.length !== 1 || list.incidents[0].command !== 'ran') throw new Error(`the incidents say ${list.incidents.map((i) => i.command).join(', ')}`)
    return 'four notes, four issues, one incident'
  })

  await step('Start agent is where the workspace is chosen; the next start proposes it again, and the launch is registered in it', async () => {
    await s.closeView('kb')
    pressTool('start-agent')
    await waitFor('the form', () => byId('agent-start'), 5000)
    const field = () => byId('agent-workspace') as HTMLSelectElement
    if (field().value !== '') throw new Error(`the first form proposes "${field().value}"`)
    choose('agent-workspace', id.wa)
    const note = await waitFor('the note of Client A', () => (textOf(byId('agent-workspace-note')).includes('Client A') ? textOf(byId('agent-workspace-note')) : null), 5000)
    agent = await s.submitAgent(`${workdir}/a`)
    pressTool('start-agent')
    await waitFor('the form again', () => byId('agent-start'), 5000)
    if (field().value !== id.wa) throw new Error(`the next form proposes "${field().value}"`)
    byId('agent-start-cancel')!.click()
    await waitFor('the form to close', () => !byId('agent-start'), 5000)
    const view = agentOf(agent.session.id)
    if (view?.workspace?.id !== id.wa) throw new Error(`the launch is in ${JSON.stringify(view?.workspace)}`)
    result.conversation = view.conversation
    const status = ok(await s.agentCall(agent, 'partnerit_status', {}), 'partnerit_status')
    if (!status.includes('Client A')) throw new Error(`partnerit_status does not name the workspace: ${status.slice(0, 300)}`)
    noLeak(status, 'partnerit_status')
    return `"${note}"`
  })

  await step('its tools see Client A and Production, and nothing else', async () => {
    const own = ok(await s.agentCall(agent, 'kb_system', { system: PREFIX.a }), 'kb_system of its own system')
    if (!own.includes(A_WORD)) throw new Error('kb_system does not show the note of its own system')
    ok(await s.agentCall(agent, 'kb_system', { system: PREFIX.p }), 'kb_system of the system inside')
    ok(await s.agentCall(agent, 'kb_system', { host: id.hostA }), 'kb_system of the host without a system')
    const hits = ok(await s.agentCall(agent, 'kb_search', { query: 'word of this side' }), 'kb_search')
    if (!hits.includes(A_WORD) || !hits.includes(P_WORD)) throw new Error(`kb_search misses its own notes: ${hits.slice(0, 400)}`)
    const none = ok(await s.agentCall(agent, 'kb_search', { query: B_WORD }), 'kb_search for a word of Client B')
    if ((JSON.parse(none) as { hits: unknown[] }).hits.length) throw new Error(`kb_search found the word of Client B: ${none.slice(0, 300)}`)
    const issues = ok(await s.agentCall(agent, 'bd', { system: PREFIX.a, args: ['list'] }), 'bd list')
    if (!issues.includes(A_WORD)) throw new Error('bd does not list the issue of its own system')
    ok(await s.agentCall(agent, 'bd', { system: PREFIX.p, args: ['list'] }), 'bd list of the system inside')
    // The session on the host of Client B is open, held by the agent without a workspace: this agent is not told of it.
    const sessions = ok(await s.agentCall(agent, 'tmux_ssh_sessions', {}), 'tmux_ssh_sessions')
    if (sessions.includes('127.0.0.1')) throw new Error(`tmux_ssh_sessions lists the session on the host of Client B: ${sessions.slice(0, 300)}`)
    for (const [what, text] of [['kb_system', own], ['kb_search', hits], ['bd', issues], ['tmux_ssh_sessions', sessions]] as const) noLeak(text, what)
    const general = await s.agentCall(agent, 'bd', { system: 'general', args: ['list'] })
    if (!general.is_error) throw new Error('the general issue database is open to an agent of a workspace')
    noLeak(general.text, 'the refusal of general')
    return 'kb_system, kb_search, bd, tmux_ssh_sessions'
  })

  await step('a name of Client B gets the same words as a name that does not exist', async () => {
    const pairs: [string, string, (name: string) => Record<string, unknown>, string, string][] = [
      ['kb_system by prefix', 'kb_system', (system) => ({ system }), PREFIX.b, 'wsnobody'],
      ['kb_system by id', 'kb_system', (system) => ({ system }), id.b, '00000000-0000-4000-8000-000000000000'],
      ['kb_system by host', 'kb_system', (host) => ({ host }), hostShort, '00000000'],
      ['kb_system of no workspace', 'kb_system', (system) => ({ system }), PREFIX.free, 'wsnobody'],
      ['kb_search in a system', 'kb_search', (system) => ({ query: 'word', system }), PREFIX.b, 'wsnobody'],
      ['kb_note', 'kb_note', (system) => ({ system, kind: 'observation', text: 'A note.', basis: 'Self-test.' }), PREFIX.b, 'wsnobody'],
      ['bd', 'bd', (system) => ({ system, args: ['list'] }), PREFIX.b, 'wsnobody'],
    ]
    for (const [what, tool, args, outside, nobody] of pairs) {
      const a = await s.agentCall(agent, tool, args(outside))
      const b = await s.agentCall(agent, tool, args(nobody))
      if (!a.is_error || !b.is_error) throw new Error(`${what}: the calls were not both refused: ${a.text.slice(0, 200)} / ${b.text.slice(0, 200)}`)
      if (a.text.split(outside).join('§') !== b.text.split(nobody).join('§')) throw new Error(`${what}: the words differ: "${a.text.slice(0, 300)}" / "${b.text.slice(0, 300)}"`)
      noLeak(a.text, what, outside)
    }
    return `${pairs.length} pairs`
  })

  let refusedAt = 0
  await step('a connect to the host of Client B opens the question before anything reaches the container; Refuse refuses', async () => {
    ok(await call('tmux_ssh_disconnect', {}), 'the disconnect of the other agent')
    await waitFor('no session', () => !services.sessions.some((x) => x.kind === 'ssh'), 15000)
    await moment('ws-before')
    const pending = connect('agent')
    pending.catch(() => undefined)
    const q = await waitFor('the question', ask, 20000)
    if (q.dataset.stage !== 'address' || q.dataset.protocol !== 'ssh') throw new Error(`the question is of the stage ${q.dataset.stage} for ${q.dataset.protocol}`)
    const said = textOf(q)
    for (const w of ['Client A', 'Client B', SYSTEM.b, `:${ssh.port}`]) if (!said.includes(w)) throw new Error(`the question does not name ${w}: "${said}"`)
    // Time enough for a connection that should not be there.
    await sleep(1500)
    if (byId('prompt-dialog') || services.sessions.some((x) => x.kind === 'ssh')) throw new Error('ssh started before the answer')
    await moment('ws-asked')
    q.querySelector<HTMLElement>('[data-testid=connect-ask-refuse]')!.click()
    refusedAt = performance.now()
    const r = await pending
    if (!r.is_error || !r.text.includes('outside_workspace')) throw new Error(`the refused connect answered: ${r.text.slice(0, 300)}`)
    noLeak(r.text, 'the refusal')
    await waitFor('the question to go', () => !ask(), 5000)
    await sleep(1000)
    await moment('ws-refused')
    result.question = said
    return `"${said}" -> ${r.text.slice(0, 200)}`
  })

  await step('for a minute after Refuse the same connect is refused without a question', async () => {
    const t0 = performance.now()
    const r = await connect('agent')
    if (!r.is_error || !r.text.includes('outside_workspace')) throw new Error(`the repeated connect answered: ${r.text.slice(0, 300)}`)
    if (performance.now() - t0 > 2000 || ask()) throw new Error('the person was asked again')
    noLeak(r.text, 'the repeated refusal')
    return 'refused at once'
  })

  await step('Allow connects; a command runs on the host, and the agent still gets no name of Client B', async () => {
    // The core asks again a minute after the first refusal (workspace_gate.rs, REFUSED_FOR).
    await sleep(Math.max(0, refusedAt + 61000 - performance.now()))
    let done = false
    const pending = connect('agent').finally(() => (done = true))
    pending.catch(() => undefined)
    const q = await waitFor('the question again', ask, 20000)
    await approve(q.querySelector<HTMLElement>('[data-testid=connect-ask-allow]'))
    const questions = await s.answerSsh(ssh.password, () => done)
    const text = ok(await pending, 'the allowed connect')
    noLeak(text, 'the answer to the connect')
    const run = ok(await s.agentCall(agent, 'tmux_ssh_run', { command: 'echo WS_$((6*7))' }), 'the command')
    if (!run.includes('WS_42')) throw new Error(`the command answered ${run.slice(0, 200)}`)
    const host = ok(await s.agentCall(agent, 'kb_system', { host: hostShort }), 'kb_system of the allowed host')
    noLeak(host, 'kb_system of the allowed host')
    const still = await s.agentCall(agent, 'kb_system', { system: PREFIX.b })
    if (!still.is_error) throw new Error('the permission for the host opened its system')
    const row = await waitFor('the session in the panel\'s list', () => services.sessions.find((x) => x.kind === 'ssh'), 10000)
    if (!row.workspaces?.some((w) => w.id === id.wb)) throw new Error(`the session is shown in ${JSON.stringify(row.workspaces)}`)
    await moment('ws-allowed')
    return `ssh asked: ${questions.join(', ')}`
  })

  await step('a second connect of the same agent to the same host asks nothing', async () => {
    ok(await s.agentCall(agent, 'tmux_ssh_disconnect', {}), 'the disconnect')
    await waitFor('no session', () => !services.sessions.some((x) => x.kind === 'ssh'), 15000)
    const questions = await connectUnasked('agent')
    ok(await s.agentCall(agent, 'tmux_ssh_disconnect', {}), 'the disconnect')
    await waitFor('no session', () => !services.sessions.some((x) => x.kind === 'ssh'), 15000)
    await moment('ws-again')
    return `ssh asked: ${questions}`
  })

  await step('an agent without a workspace is not asked', async () => {
    const questions = await connectUnasked('none')
    ok(await call('tmux_ssh_disconnect', {}), 'the disconnect')
    return `ssh asked: ${questions}`
  })

  await step('an incident of the agent of Client A', async () => {
    const r = await s.agentCall(agent, 'kb_note', { system: PREFIX.a, kind: 'observation', text: fakeToken('workspaceA'), basis: 'Self-test.' })
    if (!r.is_error || !r.text.includes('looks like a secret')) throw new Error(`the note with the fake secret answered: ${r.text.slice(0, 300)}`)
    await waitFor('the count on Incidents, of every workspace', () => textOf(byId('bar-incidents-count')) === '2', 15000)
    return 'the count says 2'
  })

  // ---- the filters of the views

  type View = 'kb' | 'issues' | 'audit' | 'incidents'
  const filterOf = (view: View) => document.querySelector<HTMLElement>(`[data-testid=workspace-filter][data-view=${view}]`)
  /** Chooses in the view's own filter; the other views keep theirs. */
  const pick = async (view: View, workspace: string) => {
    // A narrow window shows the list of Systems or a page: the filter is over the list.
    if (view === 'kb') visible('kb-back')?.click()
    await waitFor(`the workspace filter of ${view}`, () => visible(`workspace-filter-${view}`), 5000)
    choose(`workspace-filter-${view}`, workspace)
    await waitFor('the filter to stand there', () => filterOf(view)?.dataset.workspace === workspace, 5000)
    for (const other of ['kb', 'issues', 'audit', 'incidents'] as const) {
      if (other !== view && (filterOf(other)?.dataset.workspace ?? 'all') !== 'all') throw new Error(`the filter of ${view} moved the one of ${other}`)
    }
  }
  const showAll = async (view: View) => {
    choose(`workspace-filter-${view}`, '')
    await waitFor('the filter at All workspaces', () => filterOf(view)?.dataset.workspace === 'all' && !visible('workspace-filter-note'), 5000)
  }
  const idsOf = (selector: string) => [...document.querySelectorAll<HTMLElement>(selector)].filter(shown).map((e) => e.dataset.id!)
  const same = (a: string[], b: string[]) => [...new Set(a)].sort().join() === [...new Set(b)].sort().join()

  await step('the filter of Systems narrows it to the workspace and what is inside it; "All workspaces" restores the list', async () => {
    await s.openView('kb')
    // The window is too narrow for the list beside a page: back to the list, where a page is open.
    const back = visible('kb-back')
    if (back) back.click()
    const listed = () => idsOf('[data-testid=kb-system]')
    const hosts = () => idsOf('[data-testid=kb-unassigned-host], [data-testid=kb-host]')
    await waitFor('all systems first', () => same(listed(), [id.a, id.b, id.p, id.free]), 10000).catch(() => {
      throw new Error(`a view that was not narrowed lists the systems ${listed()}`)
    })
    await pick('kb', id.wa)
    await waitFor('the systems of Client A', () => same(listed(), [id.a, id.p]) && same(hosts(), [id.hostA]), 10000).catch(() => {
      throw new Error(`Client A lists the systems ${listed()} and the hosts ${hosts()}`)
    })
    await pick('kb', id.wp)
    await waitFor('the system of Production', () => same(listed(), [id.p]), 5000)
    await pick('kb', id.wb)
    await waitFor('the system of Client B', () => same(listed(), [id.b]) && same(hosts(), [id.host]), 5000)
    await showAll('kb')
    await waitFor('all systems', () => same(listed(), [id.a, id.b, id.p, id.free]) && same(hosts(), [id.host, id.hostA]), 5000)
    return '2, 1, 1 and 4 systems'
  })

  await step('the filter of Issues narrows it, and the core narrows the same way', async () => {
    await s.openView('issues')
    await waitFor('the issues', () => byId('issues-view')?.dataset.loaded === 'true', 30000)
    byId('issues-look-all')!.click()
    const titles = () => [...document.querySelectorAll<HTMLElement>('[data-testid=issues-list] [data-testid=issue-title]')].map(textOf).sort().join()
    const words = (...w: string[]) => w.map((x) => `Issue ${x}`).sort().join()
    const expect = async (workspace: string | null, ...w: string[]) => {
      await waitFor(`the issues ${w.join(', ')}`, () => titles() === words(...w), 10000).catch(() => {
        throw new Error(`the view lists "${titles()}", expected "${words(...w)}"`)
      })
      const core = await invoke<{ issues: { title: string }[] }>('issues_list', { status: 'all', ...(workspace ? { workspace } : {}) })
      if (core.issues.map((i) => i.title).sort().join() !== words(...w)) throw new Error(`the core lists ${core.issues.map((i) => i.title)}`)
    }
    await expect(null, A_WORD, P_WORD, B_WORD, FREE_WORD)
    await pick('issues', id.wa)
    await expect(id.wa, A_WORD, P_WORD)
    const outside = textOf(visible('workspace-outside'))
    await pick('issues', id.wb)
    await expect(id.wb, B_WORD)
    await showAll('issues')
    await expect(null, A_WORD, P_WORD, B_WORD, FREE_WORD)
    return `"${outside}"`
  })

  const emptyFilter = { conversation: null, sessions: [], session_keys: [], servers: [], kinds: [], outcomes: [], text: null, from: null, to: null }
  await step('the filter of Audit narrows it to the records of its systems, hosts and agents', async () => {
    await s.openView('audit')
    const rows = () => [...document.querySelectorAll<HTMLElement>('[data-testid=audit-row]')].filter(shown)
    const kinds = (kind: string) => rows().filter((r) => r.dataset.kind === kind).length
    const head = async (workspace?: string) => {
      const records: AuditRecord[] = []
      for (let before: number | null = null; ; ) {
        const page: AuditPage = await api.auditPage({ ...emptyFilter, ...(workspace ? { workspace } : {}) }, before, 100, null)
        records.push(...page.records)
        before = page.next_before
        if (before === null) return records
      }
    }
    /** Reads to the beginning of the log and compares the rows with the core's own answer. */
    const expect = async (workspace?: string) => {
      const want = (await head(workspace)).map((r) => r.seq).join()
      await waitFor(`the records of ${workspace ?? 'everything'}`, () => {
        const older = byId('audit-older')
        if (shown(older) && older.getAttribute('aria-disabled') !== 'true') older.click()
        return rows().map((r) => r.dataset.seq).join() === want
      }, 20000).catch(() => {
        throw new Error(`the view shows ${rows().length} records, the core answers ${want.split(',').length}`)
      })
      return rows().length
    }
    const all = await expect()
    if (!kinds('login') || kinds('secret_detected') !== 2) throw new Error(`"All" shows ${kinds('login')} logins and ${kinds('secret_detected')} secrets`)
    await pick('audit', id.wa)
    const a = await expect(id.wa)
    if (kinds('login') || kinds('secret_detected') !== 1 || kinds('agent_launch_workspace') !== 1) throw new Error(`Client A shows ${kinds('login')} logins, ${kinds('secret_detected')} secrets and ${kinds('agent_launch_workspace')} launches`)
    // The work of the agent of A on the allowed host of B is found in both.
    if (!kinds('ssh_connected')) throw new Error('Client A does not show the connection of its agent')
    await pick('audit', id.wb)
    const b = await expect(id.wb)
    if (kinds('agent_launch_workspace') || kinds('secret_detected') !== 1 || kinds('ssh_connected') < 4) throw new Error(`Client B shows ${kinds('agent_launch_workspace')} launches, ${kinds('secret_detected')} secrets and ${kinds('ssh_connected')} connections`)
    await showAll('audit')
    await expect()
    if (!(a < all && b < all)) throw new Error(`records: all ${all}, A ${a}, B ${b}`)
    result.audit = { all, a, b }
    return `all ${all}, Client A ${a}, Client B ${b}`
  })

  await step('the filter of Incidents narrows it; the number in the top bar counts all', async () => {
    await s.openView('incidents')
    const rows = () => idsOf('[data-testid=incident-row]')
    await waitFor('both incidents', () => rows().length === 2, 10000)
    const all = rows()
    await pick('incidents', id.wa)
    const a = await waitFor('the incident of Client A', () => (rows().length === 1 ? rows()[0]! : null), 10000)
    const said = textOf(visible('workspace-outside'))
    if (textOf(byId('bar-incidents-count')) !== '2') throw new Error(`the count reads "${textOf(byId('bar-incidents-count'))}"`)
    const core = (await api.incidentsList('open', id.wa)).incidents.map((i) => i.id)
    if (core.join() !== a) throw new Error(`the core answers ${core.length} incidents of Client A`)
    await pick('incidents', id.wb)
    const b = await waitFor('the incident of Client B', () => (rows().length === 1 && rows()[0] !== a ? rows()[0]! : null), 10000)
    await showAll('incidents')
    await waitFor('both again', () => same(rows(), all), 10000)
    if (!same([a, b], all)) throw new Error('the two workspaces do not hold the two incidents')
    return `"${said}"`
  })

  // ---- deleting

  await step('deleting Client A shows first what moves and who is concerned; Cancel changes nothing', async () => {
    await s.closeView('incidents')
    await s.openView('kb')
    await pick('kb', id.wa)
    ;(await waitFor('the way to the dialog', () => visible('kb-workspaces'), 5000)).click()
    await waitFor('the tree', () => byId('workspaces-dialog')?.dataset.step === 'tree', 5000)
    pressInRowMenu(item('workspace-row', id.wa), 'workspace-delete')
    const what = textOf(await waitFor('the preview', () => byId('workspace-delete-what'), 10000))
    for (const w of ['Production', SYSTEM.a, HOST_A]) if (!what.includes(w)) throw new Error(`the preview does not name ${w}: "${what}"`)
    for (const w of [SYSTEM.p, SYSTEM.b]) if (what.includes(w)) throw new Error(`the preview names ${w}, which does not move: "${what}"`)
    if (!byId('workspace-delete-agents')) throw new Error('the preview does not name the running agent')
    byId('workspace-delete-cancel')!.click()
    await waitFor('the tree again', () => byId('workspaces-dialog')?.dataset.step === 'tree', 5000)
    if ((await workspaces()).workspaces.length !== 3) throw new Error('Cancel deleted something')
    return `"${what}"`
  })

  await step('Delete moves the content one level up, and the filter of Systems goes to All workspaces', async () => {
    pressInRowMenu(item('workspace-row', id.wa), 'workspace-delete')
    await approve(await waitFor('the question', () => byId('workspace-delete-ok'), 10000))
    await waitFor('the tree without it', () => byId('workspaces-dialog')?.dataset.step === 'tree' && !item('workspace-row', id.wa), 10000)
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
    const list = await workspaces()
    const prod = list.workspaces.find((w) => w.id === id.wp)
    if (list.workspaces.length !== 2 || !prod || prod.parent !== null || prod.path.join() !== 'Production') throw new Error(`the core has ${JSON.stringify(list.workspaces.map((w) => w.path))}`)
    const rows = await systems()
    const at = (x: string) => rows.find((r) => r.id === x)?.workspace ?? null
    if (at(id.a) !== null || at(id.p) !== id.wp || at(id.b) !== id.wb) throw new Error(`the systems are in ${[at(id.a), at(id.p), at(id.b)]}`)
    const host = (await unassigned()).find((h) => h.host_id === id.hostA)
    if (host?.own_workspace) throw new Error(`the host without a system is in ${host.own_workspace}`)
    if (filterOf('kb')?.dataset.workspace !== 'all') throw new Error('the filter of Systems does not stand at All workspaces')
    if (scope.gone || byId('toast-workspace-gone')) throw new Error('the person\'s own deletion is told as someone else\'s')
    return 'Production at the top level; the system and the host in no workspace'
  })

  await step('the running agent sees after the deletion what it saw before', async () => {
    ok(await s.agentCall(agent, 'kb_system', { system: PREFIX.a }), 'kb_system of its system')
    ok(await s.agentCall(agent, 'kb_system', { system: PREFIX.p }), 'kb_system of the system inside')
    for (const p of [PREFIX.b, PREFIX.free]) {
      const r = await s.agentCall(agent, 'kb_system', { system: p })
      if (!r.is_error) throw new Error(`the agent sees ${p} after the deletion of its workspace`)
      noLeak(r.text, 'the refusal after the deletion', p)
    }
    await closeTab(agent.key)
    await waitForAsync('the launch to end', async () => !services.agents.some((x) => x.terminal === agent.session.id), 10000)
    return 'the same two systems'
  })

  await step('a host is moved to a new system with the same name and prefix in another workspace, with its note', async () => {
    const host = await s.addHost(HOST_MOVED, { system: id.b })
    ok(await call('kb_note', { host: host.short_id, kind: 'observation', text: `The disk is replaced in spring, ${B_WORD}.`, basis: 'Written by the window self-test.' }), 'kb_note')
    await s.showPage('host', host.host_id)
    pressInRowMenu(document.querySelector<HTMLElement>('.kb-detail-head'), 'kb-host-move')
    await waitFor('the dialog of the move', () => byId('host-move'), 5000)
    ;(byId('host-move-new') as HTMLInputElement).click()
    await waitFor('the fields of a new system', () => byId('host-move-name'), 5000)
    const given = [(byId('host-move-name') as HTMLInputElement).value, (byId('host-move-prefix') as HTMLInputElement).value]
    if (given.join() !== [SYSTEM.b, PREFIX.b].join()) throw new Error(`the form offers ${given.join(', ')}`)
    choose('host-move-workspace', id.wb)
    await waitFor('the refusal of a prefix that the workspace has', () => byId('host-move-prefix-error'), 10000)
    choose('host-move-workspace', id.wp)
    await waitFor('the preview of the move', () => byId('host-move')?.dataset.ready, 10000)
    if (!textOf(byId('host-move-notes')).includes('1')) throw new Error(`the preview says of the notes "${textOf(byId('host-move-notes'))}"`)
    await approve(byId('host-move-ok'))
    await waitFor('the dialog to close', () => {
      if (byId('host-move-problem')) throw new Error(textOf(byId('host-move-problem')))
      return !byId('host-move')
    }, 30000)
    const twin = (await systems()).find((x) => x.name === SYSTEM.b && x.id !== id.b)
    if (!twin || twin.prefix !== PREFIX.b || twin.workspace !== id.wp) throw new Error(`the new system is ${JSON.stringify(twin ?? null)}`)
    if (!twin.hosts.some((h) => h.host_id === host.host_id)) throw new Error('the host is not in the new system')
    await waitFor('the page of the new system', () => byId('kb-detail')?.dataset.id === twin.id, 10000)
    return textOf(byId('kb-status'))
  })
}
