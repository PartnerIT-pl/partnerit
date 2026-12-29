// What a tab is called and which icon it has, wherever the window shows a tab: the strip, the list of all tabs, the
// panes of two tabs, the menus. A person may give a terminal, an agent or a session a name of their own
// (workspace.ts `nameTab`); the automatic name, which says the host, the program or the folder, then stands beside it
// where there is room and in the tooltip always, so a name never hides which server a tab is on.
import type { IconName } from './components/ui/Icon.vue'
import { agentAutomaticName } from './agent-name'
import { displayLabel } from './display'
import { displaySeen, services, sessionOf } from './services'
import { namedWithAddress } from './session-title'
import { isDesktop, isViewTab, nameOf, terminalKind, type AnyTab, type StripTab, type ViewName } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** The tab of a view: its name and icon are those of its entry in the Menu. */
export const VIEW_ENTRY: Record<ViewName, { label: string; icon: IconName }> = {
  audit: { label: 'audit.entry', icon: 'list' },
  incidents: { label: 'incidents.entry', icon: 'alertOctagon' },
  issues: { label: 'issues.entry', icon: 'issues' },
  kb: { label: 'kb.entry', icon: 'layers' },
}

/** A session's name, with its address where the Sessions panel shows it (session-title.ts). */
const named = (kind: 'ssh' | 'console' | 'rdp' | 'vnc' | 'display', name: string, core: string | null) => namedWithAddress(name, sessionOf(name, kind, core), services.sessions)

/** The view of an agent's session that the person has taken control of. */
export const viewControlled = (tab: AnyTab): boolean => !isDesktop(tab) && Boolean(tab.view && sessionOf(tab.view, terminalKind(tab), tab.session.core)?.paused)

/** The name the window gives the tab. An agent's tab is named with the title the agent gives its terminal, a few words
 *  about its work; until it gives one, after the folder it was started in, then the CLI (agent-name.ts). The folder is
 *  the one of the start, so the name stays while the agent works in others (the tooltip says where). */
export function automaticTitle(t: T, tab: AnyTab): string {
  if (isDesktop(tab)) {
    if (tab.kind === 'display') return displayLabel(t, displaySeen(tab.name, tab.desktop.core))
    return t(tab.kind === 'web' ? 'web.view.title' : 'rdp.view.title', { name: tab.kind === 'web' ? tab.name : named(tab.kind, tab.name, tab.desktop.core) })
  }
  if (tab.person) return tab.person.name ? named(terminalKind(tab), tab.person.name, tab.session.core) : tab.person.host
  if (tab.view) {
    const name = named(terminalKind(tab), tab.view, tab.session.core)
    // A view the person types in is no view: the tab's mark says who has control, as a desktop's does.
    return viewControlled(tab) ? name : t('sessions.view.title', { name })
  }
  return tab.agent ? agentAutomaticName(t, tab) : t('terminal.tabTitle')
}

/** The title a program gives a plain terminal, for most shells the account, the computer and the folder; '' without one.
 *  Every plain terminal is called just "Terminal", so this is what tells several apart. The program says it, not PartnerIT:
 *  it stands beside the name, never in its place. */
export const shellTitle = (tab: StripTab): string => (isViewTab(tab) || isDesktop(tab) || tab.agent || tab.view || tab.person ? '' : tab.session.program.title)

/** What stands quietly beside the tab's name where there is room: under a name of the person's what the tab really is, and
 *  for a plain terminal its program's title. */
export const tabDetail = (t: T, tab: StripTab): string | null => (isViewTab(tab) ? null : shellTitle(tab) || (nameOf(tab) ? automaticTitle(t, tab) : null))

/** The tab's name on screen: the person's, else the automatic one. */
export const tabTitle = (t: T, tab: StripTab): string => (isViewTab(tab) ? t(VIEW_ENTRY[tab.page].label) : (nameOf(tab) ?? automaticTitle(t, tab)))

export const tabIcon = (tab: StripTab): IconName =>
  isViewTab(tab) ? VIEW_ENTRY[tab.page].icon : isDesktop(tab) ? (tab.kind === 'web' ? 'globe' : tab.kind === 'display' ? 'appWindow' : 'monitor') : tab.view ? (viewControlled(tab) ? 'terminal' : 'eye') : tab.agent ? 'agent' : 'terminal'

/** The CLI of an agent's tab, whose mark stands in place of the agent icon (cli-marks.ts); the name says it as text. */
export const tabCli = (tab: StripTab) => (isViewTab(tab) || isDesktop(tab) || tab.person || tab.view ? undefined : tab.agent)
