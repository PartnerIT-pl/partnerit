// PREVIEW-ONLY: workspaces (src/workspace-scope.ts; the contract is section 7 of the design of workspaces), answered with
// fake data, and the marks they put on the systems and hosts of kb-mock.ts and on agents and sessions.
//
// Query parameters (with the others of preview/main.ts):
//   ws=tree|deep|old      a tree of workspaces; a deep one with long names; a core that does not know workspaces.
//                         Without it the core knows them and has none, as after an update
//   wssel=client|prod|internal   the workspace filters of Systems, Issues, Audit and Incidents stand at this workspace
//   wsstart=client|prod|internal the last agent was started in this workspace: Start agent proposes it
//   wsdialog=manage|create|edit|taken|delete|delete-empty|first   the dialog that manages workspaces and its steps
//   wsmove=system|host    with view=kb: "Move to a workspace…" of the shown system or host
//   wsask=address|identity|many|bare   Claude Code wants to connect outside its workspace: the host known by its address,
//                         recognised after the login, two hosts, a host in no workspace without an address
//   wsaskshow=1           the person went to the question from its notification
//   outside=1             the hand-over question (handover=) or the new site (dialog=web-origin-agent) is about a host
//                         outside the agent's workspace
//   wsshared=0            the workspaces are this workstation's own (the standalone mode is always so)
import { nextTick } from 'vue'
import { agents } from './fixtures'
import { emit } from './emit'
import * as K from './kb-fixtures'
import type { AgentView, SessionRow } from '../api'
import type { HostRow, SystemRow } from '../kb-api'
import type { ConnectQuestion, Outside, OutsideHost, WorkspaceRef } from '../workspace-questions'
import { ui } from '../panels'
import { pressInRowMenu } from '../selftest-menu'
import { choose, rememberStarted, scope, SCOPED_VIEWS, type WorkspaceRow } from '../workspace-scope'

export const CLIENT = 'a1000000-0000-4000-8000-00000000c001'
export const PROD = 'a1000000-0000-4000-8000-00000000c002'
export const TEST = 'a1000000-0000-4000-8000-00000000c003'
export const INTERNAL = 'a1000000-0000-4000-8000-00000000c004'

interface Workspace {
  id: string
  name: string
  parent: string | null
}

const ref = (id: string, ...path: string[]): WorkspaceRef => ({ id, name: path.at(-1)!, path })
const OF_AGENT = ref(PROD, 'Client Aurora', 'Production')
const PAY: OutsideHost = { id: K.PAY01, name: 'pay01.example.test', systems: ['Billing'], workspaces: [ref(INTERNAL, 'Internal')] }
const MAIL: OutsideHost = { id: K.MAIL01, name: 'mail01.example.test', systems: [], workspaces: [] }
/** What a question about something else adds (outside=1). */
export const outsideView: Outside = { agent_workspace: OF_AGENT, hosts: [PAY] }

/** The question of wsask=; its agent is the one of the Claude Code tab. */
export function connectAsk(kind: string): ConnectQuestion {
  const now = Date.now()
  return {
    id: 21,
    kind: 'workspace_connect',
    stage: kind === 'identity' ? 'identity' : 'address',
    protocol: kind === 'many' ? 'vnc' : kind === 'bare' ? 'kubernetes' : 'ssh',
    address: kind === 'many' ? 'pay01.example.test:22 + 192.0.2.40:5901' : kind === 'bare' ? '' : kind === 'identity' ? '192.0.2.31:22' : 'pay01.example.test:22',
    ...(kind === 'bare' ? {} : { account: 'deploy' }),
    conversation: 'conv-demo-0001',
    agent: { kind: 'agent', id: 'conv-dem', cli: 'claude', terminal: 'term-agent-1', workspace: { id: PROD, name: 'Production' } },
    agent_workspace: OF_AGENT,
    hosts: kind === 'many' ? [PAY, MAIL] : kind === 'bare' ? [MAIL] : [PAY],
    asked_at_ms: now - 20_000,
    expires_at_ms: now + 280_000,
  }
}

export function workspacesPreview(q: URLSearchParams, standalone: boolean) {
  const mode = q.get('ws')
  let list: Workspace[] =
    mode === 'tree'
      ? [
          { id: CLIENT, name: 'Client Aurora', parent: null },
          { id: PROD, name: 'Production', parent: CLIENT },
          { id: TEST, name: 'Test', parent: CLIENT },
          { id: INTERNAL, name: 'Internal', parent: null },
        ]
      : mode === 'deep'
        ? [
            { id: CLIENT, name: 'Northern Lights Logistics and Warehousing', parent: null },
            { id: PROD, name: 'Production environment in the Frankfurt data centre', parent: CLIENT },
            { id: TEST, name: 'Payment services under the external audit', parent: PROD },
            ...['Acceptance', 'Backup site', 'Development', 'Disaster recovery', 'Laboratory', 'Migration 2026', 'Monitoring', 'Office network', 'Staging', 'Suppliers', 'Training', 'Warehouse'].map((name, i) => ({ id: `a1000000-0000-4000-8000-0000000d${String(i).padStart(4, '0')}`, name, parent: null })),
            { id: INTERNAL, name: 'Internal', parent: null },
          ]
        : []
  const ofSystem: Record<string, string | null> = list.length ? { [K.SHOP]: PROD, [K.BILLING]: INTERNAL, [K.TWIN]: TEST } : {}
  const ofHost: Record<string, string | null> = list.length ? { [K.MAIL01]: CLIENT } : {}
  let systemNames: { id: string; name: string }[] = []
  let hostNames: { id: string; name: string; systems: string[] }[] = []

  const named = (id: string | null | undefined) => {
    const w = list.find((x) => x.id === id)
    return w ? { id: w.id, name: w.name } : null
  }
  const fail = (code: string, data?: Record<string, unknown>): never => {
    throw { code, data }
  }
  const row = (w: Workspace): WorkspaceRow => {
    const path: string[] = []
    for (let x: Workspace | undefined = w; x; x = list.find((y) => y.id === x!.parent)) path.unshift(x.name)
    return {
      ...w,
      path,
      systems: Object.values(ofSystem).filter((v) => v === w.id).length,
      hosts: Object.values(ofHost).filter((v) => v === w.id).length,
      children: list.filter((x) => x.parent === w.id).length,
      created_by: 'alice',
      created_at: '2026-12-01T09:00:00.000Z',
    }
  }
  const changed = () => {
    void emit('workspaces-changed', null)
    void emit('kb_changed', {})
  }

  /** The host in the workspaces of its systems, or in its own while it has none. */
  const markHost = (h: HostRow): HostRow => ({
    ...h,
    own_workspace: ofHost[h.host_id] ?? null,
    workspaces: h.system_ids.length ? [...new Set(h.system_ids.flatMap((s) => ofSystem[s] ?? []))] : ofHost[h.host_id] ? [ofHost[h.host_id]!] : [],
  })
  /** What kb-mock.ts answered, with the workspaces on it. */
  function mark(cmd: string, value: unknown): unknown {
    if (mode === 'old') return value
    if (cmd === 'registry_systems_list') {
      const rows = (value as SystemRow[]).map((s) => ({ ...s, workspace: ofSystem[s.id] ?? s.workspace ?? null, hosts: s.hosts.map(markHost) }))
      systemNames = rows.map((s) => ({ id: s.id, name: s.name }))
      return rows
    }
    if (cmd === 'registry_hosts_unassigned') {
      const rows = (value as HostRow[]).map(markHost)
      hostNames = rows.map((h) => ({ id: h.host_id, name: h.given_name ?? h.machine_name ?? h.address ?? h.short_id, systems: h.system_ids }))
      return rows
    }
    return value
  }

  function handle(cmd: string, a: Record<string, unknown>): { value: unknown } | undefined {
    if (!/^workspaces?_|^registry_(system|host)_workspace_set$/.test(cmd)) return undefined
    if (mode === 'old') fail('unknown_command')
    const find = (id: unknown) => list.find((w) => w.id === id) ?? fail('workspace_unknown')
    const free = (name: string, parent: string | null, not?: string) => {
      if (list.some((w) => w.id !== not && w.parent === parent && w.name.toLowerCase() === name.trim().toLowerCase())) fail('workspace_name_taken')
    }
    switch (cmd) {
      case 'workspaces_list':
        return { value: { workspaces: list.map(row), none: { systems: 1, hosts: 2 }, shared: !standalone && q.get('wsshared') !== '0' } }
      case 'workspace_create': {
        free(String(a.name), a.parent as string | null)
        const w = { id: `a1000000-0000-4000-8000-0000000e${String(list.length).padStart(4, '0')}`, name: String(a.name).trim(), parent: (a.parent as string | null) ?? null }
        list = [...list, w]
        changed()
        return { value: row(w) }
      }
      case 'workspace_rename': {
        const w = find(a.id) as Workspace
        free(String(a.name), w.parent, w.id)
        w.name = String(a.name).trim()
        changed()
        return { value: row(w) }
      }
      case 'workspace_move': {
        const w = find(a.id) as Workspace
        for (let x = a.parent as string | null; x; x = list.find((y) => y.id === x)?.parent ?? null) if (x === w.id) fail('workspace_cycle')
        free(w.name, (a.parent as string | null) ?? null, w.id)
        w.parent = (a.parent as string | null) ?? null
        changed()
        return { value: row(w) }
      }
      case 'workspace_delete_info': {
        const w = find(a.id) as Workspace
        const up = list.find((x) => x.id === w.parent)
        return {
          value: {
            workspace: row(w),
            target: up ? row(up) : null,
            systems: systemNames.filter((s) => ofSystem[s.id] === w.id),
            hosts: hostNames.filter((h) => ofHost[h.id] === w.id).map(({ id, name }) => ({ id, name })),
            children: list.filter((x) => x.parent === w.id).map(({ id, name }) => ({ id, name })),
            agents: w.id === PROD ? [{ ...agents[0], workspace: named(PROD) }] : [],
          },
        }
      }
      case 'workspace_delete': {
        const w = find(a.id) as Workspace
        if (q.get('wschanged') === '1') fail('workspace_changed')
        for (const of of [ofSystem, ofHost]) for (const k of Object.keys(of)) if (of[k] === w.id) of[k] = w.parent
        list = list.filter((x) => x.id !== w.id).map((x) => (x.parent === w.id ? { ...x, parent: w.parent } : x))
        changed()
        const up = list.find((x) => x.id === w.parent)
        return { value: { target: up ? row(up) : null } }
      }
      case 'registry_system_workspace_set':
        ofSystem[String(a.system)] = (a.workspace as string | null) ?? null
        changed()
        return { value: { id: a.system, workspace: a.workspace } }
      case 'registry_host_workspace_set':
        ofHost[String(a.host)] = (a.workspace as string | null) ?? null
        changed()
        return { value: { host_id: a.host, own_workspace: a.workspace } }
    }
    return undefined
  }

  const until = async (ok: () => unknown) => {
    for (let i = 0; i < 100 && !ok(); i++) await new Promise((r) => setTimeout(r, 30))
  }
  const el = <E extends HTMLElement = HTMLElement>(testid: string) => document.querySelector<E>(`[data-testid=${testid}]`)

  async function scenario(): Promise<void> {
    await until(() => scope.loaded)
    const named = (v: string | null) => (v ? ({ client: CLIENT, prod: PROD, internal: INTERNAL } as Record<string, string>)[v] : undefined)
    const sel = named(q.get('wssel'))
    if (sel) for (const v of SCOPED_VIEWS) choose(v, sel)
    const started = named(q.get('wsstart'))
    if (started) rememberStarted(started)
    await nextTick()
    const dialog = q.get('wsdialog')
    if (dialog) {
      ui.workspacesOpen = true
      await until(() => el('workspaces-dialog'))
      const rowOf = (id: string) => document.querySelector<HTMLElement>(`[data-testid=workspace-row][data-id="${id}"]`)
      const type = (testid: string, v: string) => {
        const i = el<HTMLInputElement>(testid)
        if (!i) return
        i.value = v
        i.dispatchEvent(new Event('input', { bubbles: true }))
      }
      if (dialog === 'create' || dialog === 'taken') {
        el('workspace-add')?.click()
        await until(() => el('workspace-form'))
        if (dialog === 'taken') {
          type('workspace-form-name', 'internal')
          await nextTick()
          el('workspace-form-save')?.click()
          await until(() => el('workspace-form-name-error'))
        }
      }
      if (dialog === 'edit') {
        pressInRowMenu(rowOf(PROD), 'workspace-edit')
        await until(() => el('workspace-form'))
      }
      if (dialog === 'delete' || dialog === 'delete-empty') {
        pressInRowMenu(rowOf(dialog === 'delete' ? PROD : TEST), 'workspace-delete')
        await until(() => el('workspace-delete-what'))
      }
    }
    const move = q.get('wsmove')
    if (move) {
      await until(() => el('kb-item-menu'))
      pressInRowMenu(el('kb-detail'), 'kb-move-workspace')
      await until(() => el('workspace-move'))
      const s = el<HTMLSelectElement>('workspace-move-to')
      if (s && q.get('wsto')) {
        s.value = q.get('wsto') === 'none' ? '' : INTERNAL
        s.dispatchEvent(new Event('change', { bubbles: true }))
      }
    }
  }
  /** Claude Code works in Production, Copilot CLI everywhere; a session's host is in the workspace of its system. */
  const markAgents = (rows: AgentView[]) => (list.length ? rows.map((a) => ({ ...a, workspace: a.cli === 'claude' ? named(PROD) : null })) : rows)
  const markSessions = (rows: SessionRow[]) =>
    list.length ? rows.map((s) => ({ ...s, workspaces: s.systems.length ? [named(PROD)!] : [], holder: s.holder && { ...s.holder, workspace: s.holder.cli === 'claude' ? named(PROD) : null } })) : rows
  return { handle, mark, markAgents, markSessions, scenario }
}
