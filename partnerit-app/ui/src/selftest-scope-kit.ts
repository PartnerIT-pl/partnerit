// What the window self-test's cases of workspaces (selftest-workspaces.ts) and of issues (selftest-issues.ts) share: the
// steps a person takes in the Systems view and in "Start agent", and the tool calls of a real launch.
//
// The agent is the stand-in Claude Code of tests/window/stand-in. It is started through the window's own form, so the core
// registers its launch, with its workspace, exactly as for a real CLI; `/call` typed in its terminal makes it call a tool
// through `partnerit-core mcp-bridge`. The test-only direct call (`call`) is a conversation without a launch, and so without a
// workspace.
import { approve } from './selftest-press'
import { invoke } from '@tauri-apps/api/core'
import type { AgentView } from './api'
import type { HostRow, SystemRow } from './kb-api'
import { pressInRowMenu, pressTool, closeViewTab } from './selftest-menu'
import { workspace } from './workspace'
import type { WorkspacesList } from './workspace-scope'

export type ScopeTab = (typeof workspace.tabs)[number]

export interface CallResult {
  text: string
  is_error: boolean
}

/** What selftest.ts lends the cases. */
export interface ScopeKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  call: (tool: string, args: Record<string, unknown>, second?: boolean) => Promise<CallResult>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
  /** Waits for the services of the core and answers the directory the agents work under. */
  workdir: () => Promise<string>
  agentRunning: (tab: ScopeTab) => Promise<AgentView>
  type: (tab: ScopeTab, text: string) => void
  /** The lines of a terminal, a line that the terminal wrapped put together again. */
  wholeLines: (tab: ScopeTab) => string[]
}

export const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)
export const shown = (el: Element | null | undefined): el is HTMLElement => !!el && (el as HTMLElement).getClientRects().length > 0
export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))
export const textOf = (el: Element | null | undefined) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim()
/** The first element with the test id that is on the page for a person to see. */
export const visible = (id: string) => [...document.querySelectorAll<HTMLElement>(`[data-testid=${id}]`)].find(shown) ?? null
export const item = (testid: string, id: string) => document.querySelector<HTMLElement>(`[data-testid=${testid}][data-id="${id}"]`)

/** Sets a text field the way typing does, so the form's model sees it. */
export function fill(testid: string, value: string): void {
  const el = byId(testid) as HTMLInputElement | HTMLTextAreaElement | null
  if (!el) throw new Error(`no field ${testid}`)
  el.value = value
  el.dispatchEvent(new Event('input', { bubbles: true }))
}
/** Chooses an option of a list the way a person does. */
export function choose(testid: string, value: string): void {
  const el = byId(testid) as HTMLSelectElement | null
  if (!el) throw new Error(`no list ${testid}`)
  if (![...el.options].some((o) => o.value === value)) throw new Error(`${testid} does not offer "${value}": ${[...el.options].map((o) => o.value).join(', ')}`)
  el.value = value
  el.dispatchEvent(new Event('change', { bubbles: true }))
}

export const systems = () => invoke<SystemRow[]>('registry_systems_list')
export const unassigned = () => invoke<HostRow[]>('registry_hosts_unassigned')
export const workspaces = () => invoke<WorkspacesList>('workspaces_list')
/** Tells the script outside the window that a moment has come. */
export const signal = (name: string) => invoke('selftest_signal', { name })

/** The visibly fake token the cases use where a secret must be found, put together here so that the repository holds none. */
export const fakeToken = (marker: string) => ['gh', 'p_', 'FaKe0ExAmPlE1q7W', '9z2X', marker].join('').padEnd(40, '0').slice(0, 40)

export function scopeSteps(k: ScopeKit) {
  const { waitFor } = k

  async function openView(entry: 'kb' | 'issues' | 'audit' | 'incidents'): Promise<HTMLElement> {
    if (!shown(byId(`${entry}-view`))) byId(`${entry}-entry`)!.click()
    return waitFor(`the view ${entry}`, () => visible(`${entry}-view`), 10000)
  }
  async function closeView(entry: 'kb' | 'issues' | 'audit' | 'incidents'): Promise<void> {
    if (shown(byId(`${entry}-view`))) closeViewTab(entry)
    await waitFor(`the view ${entry} to close`, () => !shown(byId(`${entry}-view`)), 5000)
  }

  /** "Add workspace" in the dialog that manages them, which is open with its tree or (the first one) with its form. */
  async function addWorkspace(name: string, inside?: string): Promise<string> {
    if (inside) pressInRowMenu(item('workspace-row', inside), 'workspace-add-inside')
    else if (!byId('workspace-form')) byId('workspace-add')!.click()
    await waitFor('the form of a workspace', () => byId('workspace-form'), 5000)
    if (inside && (byId('workspace-form-parent') as HTMLSelectElement | null)?.value !== inside) throw new Error('the form does not stand inside the workspace it was opened from')
    fill('workspace-form-name', name)
    // The organisation of a test run may have a workspace of this name from another case, which arrives by itself.
    const before = new Set((await workspaces()).workspaces.map((w) => w.id))
    byId('workspace-form-save')!.click()
    await waitFor(`the tree with "${name}"`, () => byId('workspaces-dialog')?.dataset.step === 'tree' && [...document.querySelectorAll('[data-testid=workspace-row]')].some((r) => textOf(r).includes(name)), 10000)
    const row = (await workspaces()).workspaces.find((w) => w.name === name && !before.has(w.id))
    if (!row) throw new Error(`the core has no workspace "${name}"`)
    if ((row.parent ?? null) !== (inside ?? null)) throw new Error(`"${name}" stands in ${row.parent ?? 'no workspace'}`)
    return row.id
  }

  /** "Add system" in the Systems view; `into` is the workspace chosen in the form. */
  async function addSystem(name: string, prefix: string, into: string): Promise<string> {
    await openView('kb')
    ;(await waitFor('"Add system"', () => visible('kb-system-add'), 10000)).click()
    await waitFor('the form of a system', () => byId('system-form'), 5000)
    fill('system-form-name', name)
    fill('system-form-prefix', prefix)
    choose('system-form-workspace', into)
    byId('system-form-save')!.click()
    await waitFor('the form to close', () => {
      if (byId('system-form-problem')) throw new Error(textOf(byId('system-form-problem')))
      return !byId('system-form')
    }, 10000)
    const row = (await systems()).find((s) => s.name === name)
    if (!row) throw new Error(`the registry has no system "${name}"`)
    if ((row.workspace ?? '') !== into) throw new Error(`"${name}" is in the workspace ${row.workspace ?? 'none'}, chosen was ${into || 'none'}`)
    return row.id
  }

  /** "Add host" by its address, without a connection. */
  async function addHost(address: string, at: { system?: string; workspace?: string }): Promise<HostRow> {
    await openView('kb')
    ;(await waitFor('"Add host"', () => visible('kb-host-add'), 10000)).click()
    await waitFor('the form of a host', () => byId('host-form'), 5000)
    fill('host-form-address', address)
    if (at.system) choose('host-form-system', at.system)
    if (at.workspace) choose('host-form-workspace', at.workspace)
    byId('host-form-save')!.click()
    await waitFor('the form to close', () => {
      if (byId('host-form-problem')) throw new Error(textOf(byId('host-form-problem')))
      return !byId('host-form')
    }, 10000)
    const row = [...(await unassigned()), ...(await systems()).flatMap((s) => s.hosts)].find((h) => h.address?.startsWith(address))
    if (!row) throw new Error(`the registry has no host at ${address}`)
    return row
  }

  /** The page of a system or of a host in the Systems view. */
  async function showPage(kind: 'system' | 'host', id: string): Promise<void> {
    await openView('kb')
    const row = () => item('kb-system', id) ?? item('kb-host', id) ?? item('kb-unassigned-host', id)
    // On a narrow window the page of the selected row waits behind the list.
    if (byId('kb-detail')?.dataset.id !== id || !shown(byId('kb-detail'))) (await waitFor(`the ${kind} in the list`, row, 10000)).click()
    await waitFor(`the page of the ${kind}`, () => byId('kb-detail')?.dataset.id === id && shown(byId('kb-detail')), 10000)
  }

  // ---- the agent

  /** "Start agent" with the stand-in in the workspace `into`. */
  async function startIn(into: string, directory: string): Promise<ScopeTab> {
    pressTool('start-agent')
    await waitFor('the form', () => byId('agent-start'), 5000)
    choose('agent-workspace', into)
    return submitAgent(directory)
  }

  /** Chooses the stand-in and the directory in the open "Start agent" form and starts it. */
  async function submitAgent(directory: string): Promise<ScopeTab> {
    const before = workspace.tabs.length
    ;(byId('agent-cli-claude') as HTMLInputElement).click()
    fill('agent-directory', directory)
    byId('agent-start-submit')!.click()
    await waitFor('the form to close', () => !byId('agent-start'), 5000)
    const tab = await waitFor('the tab of the agent', () => workspace.tabs.length > before && workspace.tabs[workspace.tabs.length - 1])
    await k.agentRunning(tab)
    await waitFor('the stand-in to be ready', () => k.wholeLines(tab).some((l) => l.startsWith('PARTNERIT-STAND-IN: pid=')), 45000)
    return tab
  }

  const decode = (b64: string) => new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)))
  /** The text of a line `<label> <base64>;` of the stand-in, when it is there whole. */
  function printed(tab: ScopeTab, label: string): string | null {
    const line = k.wholeLines(tab).find((l) => l.startsWith(`${label} `) && l.trimEnd().endsWith(';'))
    return line ? decode(line.trimEnd().slice(label.length + 1, -1)) : null
  }
  const made = new Map<number, number>()
  /** A tool call of the agent: sent at once, answered when the returned promise is. */
  async function agentCall(tab: ScopeTab, tool: string, args: Record<string, unknown>, ms = 60000): Promise<CallResult> {
    const n = (made.get(tab.key) ?? 0) + 1
    made.set(tab.key, n)
    k.type(tab, `/call ${tool} ${JSON.stringify(args)}\r`)
    const text = await waitFor(`the answer to ${tool} (call ${n} of the agent)`, () => printed(tab, `PARTNERIT-CALL: ${n}`), ms)
    return JSON.parse(text) as CallResult
  }

  /** Answers ssh's questions (the host key, the password) until `done`; answers which ones came. */
  async function answerSsh(password: string, done: () => boolean): Promise<string[]> {
    const asked: string[] = []
    while (!done() && asked.length < 4) {
      const q = await waitFor('a question of ssh or the end of the connect', () => done() || byId('prompt-dialog'), 45000)
      if (q === true) break
      const kind = q.dataset.kind ?? ''
      asked.push(kind)
      if (kind === 'host_key_unknown') await approve(byId('prompt-accept'))
      else if (kind === 'password') {
        ;(byId('prompt-field') as HTMLInputElement).value = password
        await approve(byId('prompt-submit'))
      } else throw new Error(`unexpected question ${kind}`)
      await waitFor('the question to close', () => byId('prompt-dialog') !== q, 10000)
    }
    return asked
  }

  return { openView, closeView, addWorkspace, addSystem, addHost, showPage, startIn, submitAgent, printed, agentCall, answerSsh }
}
