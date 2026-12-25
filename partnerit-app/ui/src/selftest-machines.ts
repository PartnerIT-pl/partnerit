// The window self-test's case `machines`, free: two questions that only a person can answer, in the real window.
//   - Two machines that show the same SSH host key (two containers of one image): the second session's card never takes the
//     name of the first machine; it asks whether it is the same one, and "another machine" gives it a record of its own (job-vm1m).
//   - What an agent started on its display: a display with nothing on it is on no card (job-fo46), the agent's card leads to its terminal,
//     and closing the agent's tab while a program runs asks first. "Back" ends nothing, "end" ends the program, and a program
//     the person kept outlives the agent until they end it (job-jqvx).
// The agent is the stand-in of tests/window/stand-in, which calls the tools through the real bridge.
import { api } from './api'
import { hostQuestions } from './host-questions'
import { pressTool } from './selftest-menu'
import { approve } from './selftest-press'
import { byId, scopeSteps, shown, textOf, unassigned, type ScopeKit, type ScopeTab } from './selftest-scope-kit'
import { programNames } from './display'
import { services } from './services'
import { workspace } from './workspace'

export interface MachinesKit extends ScopeKit {
  ssh: { target: string; port: number; password: string }
  /** The port of the second container. */
  twinPort: number
}

/** The machine names of the two containers (tests/e2e-window.sh). */
const FIRST = 'partnerit-e2e-window'
const TWIN = 'partnerit-e2e-twin'

export async function machinesCase(k: MachinesKit): Promise<void> {
  const { step, call, waitFor, waitForAsync, ssh, twinPort } = k
  const s = scopeSteps(k)
  let workdir = ''

  const openPanel = async () => {
    if (!shown(byId('sessions-panel'))) pressTool('sessions-entry')
    await waitFor('the Sessions panel', () => shown(byId('sessions-panel')), 5000)
  }
  const card = () => [...document.querySelectorAll<HTMLElement>('[data-testid=session-row][data-kind=ssh]')].find(shown) ?? null
  async function connect(port: number): Promise<void> {
    let done = false
    const pending = call('tmux_ssh_connect', { target: ssh.target, port }).finally(() => (done = true))
    pending.catch(() => undefined)
    await s.answerSsh(ssh.password, () => done)
    const r = await pending
    if (r.is_error) throw new Error(`the connect answered: ${r.text.slice(0, 300)}`)
  }
  const disconnect = async () => {
    const r = await call('tmux_ssh_disconnect', {})
    if (r.is_error) throw new Error(`the disconnect answered: ${r.text.slice(0, 300)}`)
    await waitFor('no session', () => !services.sessions.some((x) => x.kind === 'ssh'), 15000)
  }

  await step('the workspace opens and the first machine is recorded by its connection', async () => {
    await k.workspaceOpens()
    workdir = await k.workdir()
    await connect(ssh.port)
    await waitForAsync('the record of the machine', async () => (await unassigned()).some((h) => h.address === `127.0.0.1:${ssh.port}`), 15000)
    if (hostQuestions.list.length) throw new Error('a question is open about the only machine')
    await disconnect()
  })

  await step('a second machine with the same host key: its card asks and does not take the first one\'s name', async () => {
    await connect(twinPort)
    await openPanel()
    const q = await waitFor('the question in the card', () => card()?.querySelector<HTMLElement>('[data-testid=host-question]'), 15000)
    const reported = textOf(q.querySelector('[data-testid=host-question-reported]'))
    const known = textOf(q.querySelector('[data-testid=host-question-known]'))
    if (q.dataset.kind !== 'name_differs' || reported !== TWIN || !known.includes(FIRST)) throw new Error(`the question is ${q.dataset.kind}: now "${reported}", known "${known}"`)
    const name = textOf(card()!.querySelector('[data-testid=session-host]'))
    if (name.includes(FIRST)) throw new Error(`the card of the second machine is called "${name}"`)
    return `card "${name}"; now "${reported}", known "${known}"`
  })

  await step('"Another machine" gives the second one a record of its own and closes the question', async () => {
    const before = (await unassigned()).length
    await approve(card()!.querySelector<HTMLElement>('[data-testid=host-question-another]'))
    await waitFor('the question to go', () => !hostQuestions.list.length && !byId('host-question'), 15000)
    const hosts = await waitForAsync('two records', async () => {
      const all = await unassigned()
      return new Set(all.map((h) => h.host_id)).size === 2 ? all : null
    }, 15000)
    const at = (port: number) => hosts.find((h) => h.address === `127.0.0.1:${port}`)
    if (!at(ssh.port) || !at(twinPort) || at(ssh.port)!.host_id === at(twinPort)!.host_id) throw new Error(`the records: ${JSON.stringify(hosts.map((h) => h.address))}`)
    await waitFor('the card with its own name', () => textOf(card()?.querySelector('[data-testid=session-host]')).includes(TWIN), 10000)
    await disconnect()
    await connect(twinPort)
    if (hostQuestions.list.length) throw new Error('the answered question came again')
    await disconnect()
    return `${before} record before, 2 after; the next connect asks nothing`
  })

  // ---- the programs of an agent

  let agent: ScopeTab
  const startAgent = async () => {
    pressTool('start-agent')
    await waitFor('the form "Start agent"', () => byId('agent-start'), 5000)
    return s.submitAgent(workdir)
  }
  const ownDisplay = () => services.displays.find((d) => d.owner === 'conversation')
  const tool = async (name: string, args: Record<string, unknown>) => {
    const r = await s.agentCall(agent, name, args)
    if (r.is_error) throw new Error(`${name}: ${r.text.slice(0, 300)}`)
  }

  await step('a display with nothing on it is on no card, and the agent\'s card leads to its terminal', async () => {
    const other = workspace.tabs[0]!
    agent = await startAgent()
    await tool('tmux_display_open', {})
    await waitForAsync('the display in the core', async () => (await api.displaySessions()).length === 1, 30000)
    await openPanel()
    await new Promise((r) => setTimeout(r, 4000))
    const rows = [...document.querySelectorAll<HTMLElement>('[data-testid=display-row]')].filter(shown)
    if (rows.length) throw new Error(`the panel shows a card for the empty display: "${textOf(rows[0])}"`)
    if (other && other.key !== agent.key) workspace.activeKey = other.key
    const show = await waitFor('"Show" on the agent\'s card', () => [...document.querySelectorAll<HTMLElement>('[data-testid=agent-show]')].find(shown), 5000)
    show.click()
    await waitFor('the agent\'s terminal in front', () => workspace.activeKey === agent.key, 5000)
  })

  const closeByPerson = (tab: ScopeTab) => byId(`close-${tab.key}`)!.click()
  const runProgram = async () => {
    await tool('tmux_display_run', { command: `python3 ${workdir}/window.py` })
    await waitFor('the program on the agent\'s display', () => {
      const d = ownDisplay()
      return d && programNames(d).length > 0
    }, 30000)
  }

  await step('closing the agent\'s tab while a program runs asks first; "Back" ends nothing', async () => {
    await runProgram()
    await waitFor('the card of the display', () => [...document.querySelectorAll('[data-testid=display-row]')].some(shown), 15000)
    closeByPerson(agent)
    await waitFor('the question', () => byId('agent-programs'), 10000)
    const names = textOf(byId('agent-programs-list'))
    if (!/python/.test(names)) throw new Error(`the question names "${names}"`)
    byId('agent-programs-back')!.click()
    await waitFor('the question to close', () => !byId('agent-programs'), 5000)
    if (!workspace.tabs.some((t) => t.key === agent.key) || !ownDisplay()) throw new Error('"Back" ended something')
    return `asked about "${names}"`
  })

  await step('"End" ends the program and the display with the agent', async () => {
    closeByPerson(agent)
    await waitFor('the question', () => byId('agent-programs'), 10000)
    await approve(byId('agent-programs-end'))
    await waitFor('the tab to close', () => !byId('agent-programs') && !workspace.tabs.some((t) => t.key === agent.key), 30000)
    await waitForAsync('the display to end', async () => !(await api.displaySessions()).length, 15000)
  })

  await step('a program the person keeps outlives the agent, and its card ends it', async () => {
    agent = await startAgent()
    await runProgram()
    closeByPerson(agent)
    await waitFor('the question', () => byId('agent-programs'), 10000)
    byId('agent-programs-keep')!.click()
    await waitFor('the tab to close', () => !byId('agent-programs') && !workspace.tabs.some((t) => t.key === agent.key), 30000)
    await openPanel()
    const end = await waitFor('the kept program\'s card', () => [...document.querySelectorAll<HTMLElement>('[data-testid=display-programs-end]')].find(shown), 15000)
    end.click()
    await waitFor('the question before the end', () => byId('confirm-programs-end'), 5000)
    await approve(byId('confirm-programs-ok'))
    await waitForAsync('the display to end', async () => !(await api.displaySessions()).length, 30000)
    await waitFor('no card of a display', () => ![...document.querySelectorAll('[data-testid=display-row]')].some(shown), 10000)
  })
}
