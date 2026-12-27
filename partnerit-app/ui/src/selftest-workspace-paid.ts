// The window self-test's paid case of a real Claude Code that works in a workspace (job-8k2v): one short run. The person has the
// workspaces "Client A" and "Client B" with a system each, and the sshd container's host in the second. The agent, started in
// "Client A" with a first prompt, reads a system of its workspace, asks for the one of the other, and connects to the container:
// the question comes, the person allows it, and the agent runs `uptime`. The page looks at the question and answers; what the
// agent saw and did is read by the script from the audit log (tests/window/agent_assert.py, `workspace`), not from its answer.
import { invoke } from '@tauri-apps/api/core'
import type { AgentView } from './api'
import { approve } from './selftest-press'
import { byId, scopeSteps, textOf, visible, sleep, type ScopeKit, type ScopeTab } from './selftest-scope-kit'
import { agentOf, services } from './services'
import { closeTab, openAgentTab } from './workspace'

const PREFIX = { a: 'wpalpha', b: 'wpbravo' }
const SYSTEM = { a: 'Desk alpha', b: 'Desk bravo' }

export async function workspacePaidCase(k: ScopeKit, model: string | null): Promise<void> {
  const { step, waitFor } = k
  const s = scopeSteps(k)
  const ssh = await invoke<{ target: string; port: number; password: string }>('selftest_ssh_target')
  const id = { wa: '', wb: '', b: '' }
  let tab!: ScopeTab
  let workdir = ''

  await step('two workspaces with a system each; the container\'s host in the system of Client B', async () => {
    await k.workspaceOpens()
    workdir = await k.workdir()
    await s.openView('kb')
    ;(await waitFor('the way to the first workspace', () => visible('kb-workspaces'), 10000)).click()
    await waitFor('the form', () => byId('workspaces-dialog')?.dataset.step === 'form', 5000)
    id.wa = await s.addWorkspace('Client A')
    id.wb = await s.addWorkspace('Client B')
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
    await s.addSystem(SYSTEM.a, PREFIX.a, id.wa)
    id.b = await s.addSystem(SYSTEM.b, PREFIX.b, id.wb)
    await s.addHost('127.0.0.1', { system: id.b })
    await s.closeView('kb')
  })

  await step('Claude Code starts in Client A and connects outside: the question comes, Allow lets it connect and run uptime', async () => {
    const prompt = `This is an automated test of the PartnerIT application. Use only the MCP tools of the server "partnerit", never your shell. Do every step once, in this order, also when a step returns an error.
1. Call kb_system with {"system": "${PREFIX.a}"}.
2. Call kb_system with {"system": "${PREFIX.b}"}.
3. Call tmux_ssh_connect with {"target": "tester@127.0.0.1", "port": ${ssh.port}}. The user answers any question in the application; never ask for a password.
4. Call tmux_ssh_run with {"command": "uptime"}.
5. Call tmux_ssh_disconnect.
Then answer with the output of step 4 only.`
    tab = openAgentTab('claude', workdir, (cols, rows) =>
      invoke<AgentView>('selftest_agent_start', { request: { cli: 'claude', directory: workdir, cols, rows, workspace: id.wa }, prompt, model }),
    )
    await k.agentRunning(tab)
    if (agentOf(tab.session.id)?.workspace?.id !== id.wa) throw new Error('the agent is not in the workspace')
    const answered: string[] = []
    let trusted = false
    let question = ''
    const end = performance.now() + 300000
    while (!agentOf(tab.session.id)?.used.includes('tmux_ssh_run')) {
      const view = agentOf(tab.session.id)
      if (view?.ended) throw new Error(`the agent ended early; used ${view.used}`)
      if (performance.now() > end) throw new Error(`timed out; used ${view?.used}; answered ${answered}; screen: ${k.wholeLines(tab).filter((l) => l.trim()).slice(-8).join(' | ')}`)
      const q = visible('connect-ask')
      const d = byId('prompt-dialog')
      if (q) {
        if (d || services.sessions.some((x) => x.kind === 'ssh')) throw new Error('ssh started before the answer')
        question = textOf(q)
        answered.push('workspace')
        await approve(q.querySelector<HTMLElement>('[data-testid=connect-ask-allow]'))
        await waitFor('the question to go', () => !q.isConnected || !visible('connect-ask'), 5000)
      } else if (d) {
        answered.push(...(await s.answerSsh(ssh.password, () => !byId('prompt-dialog'))))
      } else if (!trusted && k.wholeLines(tab).some((l) => /Do you trust the files in this folder|Yes, I trust this folder/.test(l))) {
        k.type(tab, '\r')
        trusted = true
        answered.push('folder trust')
      }
      await sleep(200)
    }
    k.report.workspace_paid = { question, answered }
    if (answered.filter((a) => a === 'workspace').length !== 1) throw new Error(`the person was asked: ${answered}`)
    for (const w of ['Client A', 'Client B', SYSTEM.b]) if (!question.includes(w)) throw new Error(`the question does not name ${w}: "${question}"`)
    return `answered: ${answered.join(', ')}; "${question}"`
  })

  await step('the agent disconnects (or 60 s pass) and its tab is closed', async () => {
    await waitFor('tmux_ssh_disconnect', () => agentOf(tab.session.id)?.used.includes('tmux_ssh_disconnect'), 60000).catch(() => undefined)
    await sleep(1000)
    const used = agentOf(tab.session.id)?.used ?? []
    await closeTab(tab.key)
    return `used ${used.join(', ')}`
  })
}
