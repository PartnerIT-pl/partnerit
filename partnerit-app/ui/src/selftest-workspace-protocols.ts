// The window self-test's case of the workspace question before an RDP, a VNC and a web connection (job-8k2v); SSH has it in
// selftest-workspaces.ts, a cluster in selftest-cluster.ts. Started with the stored login, free (no model call), against the
// containers of tests/xrdp, tests/vnc and tests/web, each behind a counter of connections (tests/window/counting_proxy.py), so
// that the script sees every connection that was tried, whatever the server says of it.
//   1. The person makes the workspaces "Client A" and "Client B", a system in each, and adds the host 127.0.0.1 to the second:
//      one machine with a desktop, a VNC server and a web page.
//   2. For each protocol an agent of "Client A" (the stand-in Claude Code) connects: the question comes and nothing else;
//      Refuse connects nothing. A second agent of "Client A" gets Allow: it connects and uses the session, and its next connection
//      asks nothing, also by another protocol, because the answer is about the host.
// The script compares the times of the counter with those of the signals wp-<protocol>-{before,refused,allowed,again}, and reads
// the audit log.
import { invoke } from '@tauri-apps/api/core'
import { api } from './api'
import { approve } from './selftest-press'
import { pressTool } from './selftest-menu'
import { byId, scopeSteps, shown, signal, sleep, textOf, visible, type CallResult, type ScopeKit, type ScopeTab } from './selftest-scope-kit'
import { services } from './services'
import { closeTab, workspace } from './workspace'

type Protocol = 'rdp' | 'vnc' | 'web'
const SYSTEM = { a: 'Desk alpha', b: 'Desk bravo' }
const PREFIX = { a: 'wpalpha', b: 'wpbravo' }
const HOST = '127.0.0.1'

interface Target {
  target: string
  port: number
  password: string
}

export async function workspaceProtocolsCase(k: ScopeKit): Promise<void> {
  const { step, waitFor, waitForAsync } = k
  const s = scopeSteps(k)
  const rdp = await invoke<Target>('selftest_rdp_target')
  const vnc = await invoke<Target>('selftest_vnc_target')
  // "http://… https://…"; the first one is counted.
  const page = (await invoke<{ url: string }>('selftest_web_target')).url.split(' ')[0]!
  const id = { wa: '', wb: '', a: '', b: '', host: '' }
  const said: Record<string, string> = {}
  k.report.workspace_protocols = { ids: id, questions: said }
  let workdir = ''

  const ok = (r: CallResult, what: string): string => {
    if (r.is_error) throw new Error(`${what} failed: ${r.text.slice(0, 400)}`)
    return r.text
  }
  const noLeak = (text: string, what: string) => {
    const found = [SYSTEM.b, PREFIX.b, 'Client B', id.b, id.wb].filter((w) => w && text.includes(w))
    if (found.length) throw new Error(`${what} tells the agent of ${found.join(', ')}: ${text.slice(0, 400)}`)
  }
  const moment = (name: string) => signal(`wp-${name}`)
  const ask = () => visible('connect-ask')
  const prompt = () => byId('rdp-prompt') ?? byId('vnc-prompt') ?? byId('web-prompt') ?? byId('prompt-dialog')
  const session = (p: Protocol) => services.sessions.find((x) => x.kind === p)

  const how: Record<Protocol, { connect: string; args: Record<string, unknown>; address: string; use: string; end: string }> = {
    rdp: { connect: 'tmux_rdp_connect', args: { host: HOST, port: rdp.port, account: rdp.target.split('@')[0] }, address: `${HOST}:${rdp.port}`, use: 'tmux_rdp_status', end: 'tmux_rdp_disconnect' },
    vnc: { connect: 'tmux_vnc_connect', args: { host: HOST, port: vnc.port }, address: `${HOST}:${vnc.port}`, use: 'tmux_vnc_status', end: 'tmux_vnc_disconnect' },
    web: { connect: 'tmux_web_open', args: { url: `${page}/table`, purpose: 'Window self-test of workspaces' }, address: page, use: 'tmux_web_snapshot', end: 'tmux_web_close' },
  }
  const connect = (agent: ScopeTab, p: Protocol) => {
    const pending = s.agentCall(agent, how[p].connect, how[p].args, 240000)
    pending.catch(() => undefined)
    return pending
  }
  /** Answers the certificate and the password of a connection until it is made; the workspace question must not come. */
  async function finish(pending: Promise<CallResult>, p: Protocol): Promise<string> {
    let done = false
    void pending.finally(() => (done = true)).catch(() => undefined)
    const asked: string[] = []
    while (!done) {
      if (ask()) throw new Error('the person was asked about the workspace again')
      const q = byId('rdp-prompt') ?? byId('vnc-prompt')
      if (q && asked.length < 4) {
        const of = q === byId('rdp-prompt') ? 'rdp' : 'vnc'
        asked.push(q.dataset.kind ?? '')
        if (q.dataset.kind === 'certificate_unknown') await approve(byId('rdp-prompt-accept'))
        else if (q.dataset.kind === 'password') {
          ;(byId(`${of}-prompt-field`) as HTMLInputElement).value = (of === 'rdp' ? rdp : vnc).password
          await approve(byId(`${of}-prompt-submit`))
        } else throw new Error(`unexpected question ${q.dataset.kind}`)
        await waitFor('the question to close', () => !q.isConnected || byId(`${of}-prompt`)?.dataset.kind !== asked[asked.length - 1], 15000)
      }
      await sleep(50)
    }
    noLeak(ok(await pending, `the ${p} connection`), 'the answer to the connection')
    return asked.join(', ') || 'nothing'
  }
  async function question(p: Protocol): Promise<HTMLElement> {
    const q = await waitFor(`the question before ${p}`, ask, 30000)
    if (q.dataset.stage !== 'address' || q.dataset.protocol !== p) throw new Error(`the question is of the stage ${q.dataset.stage} for ${q.dataset.protocol}`)
    const text = textOf(q)
    for (const w of ['Client A', 'Client B', SYSTEM.b, how[p].address]) if (!text.includes(w)) throw new Error(`the question does not name ${w}: "${text}"`)
    return q
  }
  async function endSession(agent: ScopeTab, p: Protocol): Promise<void> {
    ok(await s.agentCall(agent, how[p].end, {}), 'the end of the session')
    await waitFor('no session', () => !session(p), 20000)
  }
  async function endAgent(agent: ScopeTab): Promise<void> {
    await closeTab(agent.key)
    await waitForAsync('the launch to end', async () => !services.agents.some((x) => x.terminal === agent.session.id), 15000)
  }

  await step('two workspaces with a system each; the host 127.0.0.1 is added to the system of Client B', async () => {
    await k.workspaceOpens()
    workdir = await k.workdir()
    await k.waitForAsync('the RDP layer', () => api.rdpPromptsPending().then(() => true, () => false), 20000)
    const browser = (await api.webStatus()).browser
    if (!browser.available) throw new Error(`no browser: ${JSON.stringify(browser)}`)
    await s.openView('kb')
    ;(await waitFor('the way to the first workspace', () => visible('kb-workspaces'), 10000)).click()
    await waitFor('the form of the first workspace', () => byId('workspaces-dialog')?.dataset.step === 'form', 5000)
    id.wa = await s.addWorkspace('Client A')
    id.wb = await s.addWorkspace('Client B')
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
    id.a = await s.addSystem(SYSTEM.a, PREFIX.a, id.wa)
    id.b = await s.addSystem(SYSTEM.b, PREFIX.b, id.wb)
    const host = await s.addHost(HOST, { system: id.b })
    id.host = host.host_id
    if (host.workspaces?.join() !== id.wb) throw new Error(`the host is in ${JSON.stringify(host.workspaces)}`)
    await s.closeView('kb')
    return `${HOST} in ${SYSTEM.b}`
  })

  for (const p of ['rdp', 'vnc', 'web'] as const) {
    await step(`${p}: the question comes before anything is sent, on the agent's tab and among what waits in the Sessions panel; Refuse connects nothing`, async () => {
      const agent = await s.startIn(id.wa, `${workdir}/a`)
      await moment(`${p}-before`)
      const pending = connect(agent, p)
      const q = await question(p)
      if (q.dataset.place !== 'tab') throw new Error(`the question stands in ${q.dataset.place}`)
      said[p] = textOf(q)
      // Time enough for a connection that should not be there.
      await sleep(2000)
      if (prompt() || session(p)) throw new Error(`${p} started before the answer`)
      if (p === 'rdp') {
        pressTool('sessions-entry')
        const entry = await waitFor('the question in the Sessions panel', () => document.querySelector<HTMLElement>('[data-testid=session-connect-ask] [data-testid=connect-ask]'), 5000)
        if (!shown(entry) || !textOf(entry).includes('Client B')) throw new Error(`the panel says "${textOf(entry)}"`)
        entry.querySelector<HTMLElement>('[data-testid=connect-ask-refuse]')!.click()
      } else q.querySelector<HTMLElement>('[data-testid=connect-ask-refuse]')!.click()
      const r = await pending
      if (!r.is_error || !r.text.includes('outside_workspace')) throw new Error(`the refused connection answered: ${r.text.slice(0, 300)}`)
      noLeak(r.text, 'the refusal')
      await waitFor('the question to go', () => !document.querySelector('[data-testid=connect-ask]'), 5000)
      await sleep(1000)
      if (prompt() || session(p)) throw new Error(`${p} started after Refuse`)
      await moment(`${p}-refused`)
      if (p === 'rdp' && shown(byId('sessions-panel'))) byId('sessions-close')?.click()
      await endAgent(agent)
      return `"${said[p]}"`
    })

    await step(`${p}: Allow connects once; the agent uses the session, and its next connection asks nothing`, async () => {
      const agent = await s.startIn(id.wa, `${workdir}/a`)
      const pending = connect(agent, p)
      const q = await question(p)
      await approve(q.querySelector<HTMLElement>('[data-testid=connect-ask-allow]'))
      await waitFor('the question to go', () => !document.querySelector('[data-testid=connect-ask]'), 5000)
      const asked = await finish(pending, p)
      const row = await waitFor('the session in the list', () => session(p), 15000)
      // Client B alone: also the record that the connection made of the machine is not the agent's workspace's.
      if (row.workspaces?.map((w) => w.id).join() !== id.wb) throw new Error(`the session is shown in ${JSON.stringify(row.workspaces)}`)
      noLeak(ok(await s.agentCall(agent, how[p].use, {}), 'the use of the session'), how[p].use)
      await moment(`${p}-allowed`)
      await endSession(agent, p)
      const again = await finish(connect(agent, p), p)
      await endSession(agent, p)
      await moment(`${p}-again`)
      let other = ''
      if (p === 'vnc') {
        await finish(connect(agent, 'web'), 'web')
        ok(await s.agentCall(agent, how.web.use, {}), 'the page of the allowed host')
        await endSession(agent, 'web')
        other = '; the web page of the same host without a question'
      }
      await endAgent(agent)
      return `asked for ${asked}, then ${again}${other}`
    })
  }

  await step('an agent without a workspace opens the page without a question', async () => {
    let asked = false
    const watch = window.setInterval(() => (asked ||= Boolean(ask())), 50)
    ok(await k.call('tmux_web_open', how.web.args), 'the web session')
    ok(await k.call('tmux_web_close', {}), 'the end of the web session')
    clearInterval(watch)
    if (asked) throw new Error('the person was asked')
    if (workspace.tabs.some((t) => t.agent)) throw new Error('an agent is left')
  })
}
