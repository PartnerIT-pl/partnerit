// The words of workspaces that more than one place needs: refusals of the core, and the agents that a change reaches.
import { services } from './services'
import { asApiError, shownCore, type AgentView, type ApiError } from './api'
import { notify } from './notify'
import { prefixTakenText } from './kb-text'
import { hasWorkspaces, pathText, rowById, workspacePath, workspacesApi } from './workspace-scope'

type T = (key: string, named?: Record<string, unknown>) => string

export function workspaceErrorText(t: T, te: (key: string) => boolean, e: ApiError): string {
  if (e.code === 'host_follows_systems') {
    const named = Array.isArray(e.data?.systems) ? e.data.systems.flatMap((s) => (typeof s === 'string' ? [s] : typeof s?.name === 'string' ? [s.name] : [])) : []
    return t('workspaces.errors.host_follows_systems', { systems: named.join(', ') || '…' })
  }
  if (e.code === 'registry_prefix_taken') return prefixTakenText(t, e)
  // The depth of the tree and the number of workspaces have limits of their own.
  if (e.code === 'workspace_limit' && typeof e.data?.what === 'string' && e.data.what.startsWith('levels')) return t('workspaces.errors.depth', { n: Number(e.data.most) })
  const key = `workspaces.errors.${e.code}`
  return te(key) ? t(key) : te(`errors.${e.code}`) ? t(`errors.${e.code}`) : t('workspaces.errors.other', { code: e.code })
}

/** The running agents of the core in use that work in a workspace. */
export const scopedAgents = (): AgentView[] => services.agents.filter((a) => !a.ended && a.workspace && (a.core ?? shownCore()) === shownCore())

/** "Claude Code (Client Aurora / Production)". */
export const agentInWorkspace = (t: T, a: AgentView): string => `${t(`agent.cli.${a.cli}`)} (${a.workspace ? workspaceOf(t, a.workspace) : t('workspaces.start.none')})`

/** A workspace that an agent or a session names: with its path when the list has it, else by the name it came with. The
 *  core names the first live workspace above a deleted one; with none above, the name is empty. */
export const workspaceOf = (t: T, w: { id: string; name: string }): string => {
  const row = rowById(w.id)
  return row ? pathText(row) : w.name || t('workspaces.deletedOne')
}

/** Puts an item that was just added into the workspace the form had. The item stays when this fails, and the person is told. */
export async function placeInWorkspace(t: T, te: (key: string) => boolean, what: { system: string } | { host: string }, name: string, workspace: string): Promise<void> {
  if (!workspace || !hasWorkspaces()) return
  try {
    if ('system' in what) await workspacesApi.setSystem(what.system, workspace)
    else await workspacesApi.setHost(what.host, workspace)
  } catch (e) {
    notify({ key: 'workspace-not-placed', tone: 'warning', icon: 'alert', title: t('workspaces.notPlaced', { name, workspace: workspacePath(workspace) }), text: workspaceErrorText(t, te, asApiError(e)), testid: 'toast-workspace-not-placed' })
  }
}

/** What a record of the audit log about workspaces or issues says in one line; null: another kind, or nothing to add. */
export function scopeAuditText(t: T, kind: string, d: Record<string, unknown>): string | null {
  const s = (v: unknown) => (typeof v === 'string' && v ? v : null)
  const place = (v: unknown) => s(v) ?? t('workspaces.none')
  if (kind === 'workspace_created' && s(d.name)) return s(d.parent_name) ? `${d.parent_name} / ${d.name}` : s(d.name)
  if (kind === 'workspace_renamed') return t('audit.summary.workMode', { from: s(d.name_before) ?? '', to: s(d.name_after) ?? '' })
  if (kind === 'workspace_moved') return t('workspaces.audit.moved', { name: s(d.name) ?? '', from: s(d.parent_before_name) ?? t('workspaces.form.top'), to: s(d.parent_after_name) ?? t('workspaces.form.top') })
  if (kind === 'workspace_deleted') return t('workspaces.audit.deleted', { name: s(d.name) ?? '', to: place(d.moved_to_name) })
  if (kind === 'system_workspace_changed' || kind === 'host_workspace_changed') return t('workspaces.audit.moved', { name: s(d.name) ?? '', from: place(d.before_name), to: place(d.after_name) })
  if (kind === 'agent_launch_workspace') return s(d.name)
  if (kind.startsWith('issue_')) return s(d.issue)
  return null
}
