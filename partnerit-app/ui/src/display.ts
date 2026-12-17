// Display sessions in the window (src-tauri/src/display_windows.rs): where each one is shown, a tab of the main window
// or a separate window of its own, and what it is called on screen.
//
// The place is the window's: `display_open` and `display_move` put a session in a tab or a window and say so to every
// window with the event `display-place`. The main window's page follows that event alone: a session put in a tab gets
// its tab (or the open one is selected), a session moved to a window loses its tab, and a separate window the person
// closed changes nothing here (the session goes on). The separate window's page (DisplayWindow.vue) ignores the event.
//
// A display session is named by the programs started in it, as the core lists them (the executables' file names:
// "gedit, firefox"). Its owner (the person, or an agent: its CLI and the tab of its launch while that is open) is said
// beside that, and stands for the programs while the core names none. The first program's name is the key of the
// remembered choice of place and the separate window's title.
import { listen } from '@tauri-apps/api/event'
import { api, DISPLAY_PLACE_EVENT, type DisplayPlace, type DisplayShown, type DisplayView } from './api'
import { agentsFor, services } from './services'
import { closeTab, displayTab, openDesktopTab, startedTabOf, type Tab } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** The agent whose conversation owns a display session, if it is one of this window's launches. */
const agentOfDisplay = (view: DisplayView | undefined) =>
  view?.owner === 'conversation' && view.conversation ? agentsFor(view.core ?? null).find((a) => a.conversation === view.conversation) : undefined

/** The programs started in a display session, by their file names, each once, in the order they were started. */
export function programNames(view: DisplayView | undefined): string[] {
  return [...new Set((view?.programs ?? []).map((p) => p.program).filter(Boolean))]
}

/** The open tab of the agent whose display session it is. */
export function agentTabOfDisplay(view: DisplayView | undefined): Tab | undefined {
  const agent = agentOfDisplay(view)
  return agent?.terminal ? startedTabOf(agent.terminal, view?.core ?? null) : undefined
}

/** There is something to see or to decide on the display: a window, a running program, or programs its agent left. Only then
 *  the Sessions panel has it. A core that cannot tell about windows says what runs; an older one only what was started. */
export const hasPrograms = (view: DisplayView) => view.windows === 'some' || Boolean(view.left) || (view.running ?? view.programs).length > 0

/** No program has a window on the display: its picture is black. A core that cannot tell says nothing. */
export const isEmptyDisplay = (view: DisplayView | undefined) => view?.windows === 'none' && view.state === 'active' && !view.left

/** What an empty display is for, under "No program has a window here now". */
export function emptyDisplayText(t: T, view: DisplayView | undefined): string {
  if (view?.owner === 'person') return t('display.empty.person')
  const agent = agentOfDisplay(view)
  return agent ? t('display.empty.agent', { agent: t(`agent.cli.${agent.cli}`) }) : t('display.empty.other')
}

/** Whose programs a display session shows: "Your graphical programs", "Graphical programs of Claude Code, tab 2". */
export function displayOwner(t: T, view: DisplayView | undefined): string {
  if (view?.left) return t('programs.from', { agent: t('audit.who.agent', { cli: t(`agent.cli.${view.left.cli}`), id: view.left.conversation.slice(0, 8) }) })
  if (view?.owner === 'person') return t('display.label.person')
  const agent = agentOfDisplay(view)
  if (!agent) return t('display.label.other')
  const tab = agentTabOfDisplay(view)
  return tab ? t('display.label.agentTab', { agent: t(`agent.cli.${agent.cli}`), tab: tab.number }) : t('display.label.agent', { agent: t(`agent.cli.${agent.cli}`) })
}

/**
 * The stable name of a display session's programs: the first program's file name, else whose programs they are
 * ("Your graphical programs", "Graphical programs of Claude Code"). The choice of a tab or a window is remembered under it, and a separate
 * window is titled with it.
 */
export function displayProgram(t: T, view: DisplayView | undefined): string {
  const first = programNames(view)[0]
  if (first) return first
  if (view?.owner === 'person') return t('display.label.person')
  const agent = agentOfDisplay(view)
  return agent ? t('display.label.agent', { agent: t(`agent.cli.${agent.cli}`) }) : t('display.label.other')
}

/** The name of a display session on screen (its tab, its row, its bar): the programs started in it, else its owner. */
export function displayLabel(t: T, view: DisplayView | undefined): string {
  // After its agent has ended a display is what still runs on it.
  const names = view?.left ? [...new Set((view.running ?? []).map((p) => p.program).filter(Boolean))] : programNames(view)
  if (!names.length) return displayOwner(t, view)
  if (names.length <= 2) return names.join(', ')
  return t('display.label.programsMore', { names: names.slice(0, 2).join(', '), n: names.length - 2 })
}

function onPlace(p: DisplayShown): void {
  services.displayPlaces = [...services.displayPlaces.filter((x) => !(x.core === p.core && x.name === p.name)), ...(p.place === 'none' ? [] : [p])]
  if (p.place === 'tab') {
    openDesktopTab(p.name, 'display', p.core)
    return
  }
  const tab = displayTab(p.name, p.core)
  if (p.place === 'window' && tab) void closeTab(tab.key, { moved: true })
}

/** Follows where display sessions are shown (see the head of this file); subscribes first, then reads. */
export async function initDisplays(): Promise<void> {
  await listen<DisplayShown>(DISPLAY_PLACE_EVENT, (e) => onPlace(e.payload))
  try {
    services.displayPlaces = await api.displayPlaces()
  } catch {
    // The window cannot say now: the events bring the places.
  }
}

/** Shows a display session where the person chose for its programs before (a tab when nothing was chosen). */
export function showDisplay(t: T, view: DisplayView, place?: DisplayPlace): Promise<DisplayShown> {
  return api.displayOpen(view.name, displayProgram(t, view), place, sizeOf(view), view.core ?? null)
}

/** The size of a separate window that holds the session's desktop and the bar above it (logical pixels). */
export function sizeOf(view: { width: number; height: number } | undefined, chrome = 40): { width: number; height: number } | undefined {
  return view && view.width && view.height ? { width: view.width, height: view.height + chrome } : undefined
}
