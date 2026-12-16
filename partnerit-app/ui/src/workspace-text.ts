// The words of workspaces that more than one place needs: refusals of the core, and the agents that a change reaches.
import { services } from './services'
import { asApiError, shownCore, type AgentView, type ApiError } from './api'
import { notify } from './notify'
import { hasWorkspaces, pathText, rowById, workspacePath, workspacesApi } from './workspace-scope'

type T = (key: string, named?: Record<string, unknown>) => string

export function workspaceErrorText(t: T, te: (key: string) => boolean, e: ApiError): string {
  if (e.code === 'host_follows_systems') {
    const named = Array.isArray(e.data?.systems) ? e.data.systems.flatMap((s) => (typeof s === 'string' ? [s] : typeof s?.name === 'string' ? [s.name] : [])) : []
    return t('workspaces.errors.host_follows_systems', { systems: named.join(', ') || '…' })
  }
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
