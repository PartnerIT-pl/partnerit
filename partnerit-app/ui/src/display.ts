// Display sessions in the window (src-tauri/src/display_windows.rs): where each one is shown, a tab of the main window
// or a separate window of its own, and what it is called on screen.
//
// The place is the window's: `display_open` and `display_move` put a session in a tab or a window and say so to every
// window with the event `display-place`. The main window's page follows that event alone: a session put in a tab gets
// its tab (or the open one is selected), a session moved to a window loses its tab, and a separate window the person
// closed changes nothing here (the session goes on). The separate window's page (DisplayWindow.vue) ignores the event.
//
// A display session is named by whose programs it shows: the person's own, or an agent's (its CLI, and the tab of its
// launch while that is open). The core does not say which program runs in it, so the name of the owner stands for the
// program where the window needs one: the choice of place is remembered under it, and the separate window is titled
// with it.
import { listen } from '@tauri-apps/api/event'
import { api, DISPLAY_PLACE_EVENT, type DisplayPlace, type DisplayShown, type DisplayView } from './api'
import { services } from './services'
import { closeTab, displayTab, openDesktopTab, workspace } from './workspace'

type T = (key: string, named?: Record<string, unknown>) => string

/** The agent whose conversation owns a display session, if it is one of this window's launches. */
const agentOfDisplay = (view: DisplayView | undefined) =>
  view?.owner === 'conversation' && view.conversation ? services.agents.find((a) => a.conversation === view.conversation && (a.core ?? null) === (view.core ?? null)) : undefined

/**
 * The stable name of a display session's programs: "Your programs", or "Programs of Claude Code". The choice of a
 * tab or a window is remembered under it, and a separate window is titled with it.
 */
export function displayProgram(t: T, view: DisplayView | undefined): string {
  if (view?.owner === 'person') return t('display.label.person')
  const agent = agentOfDisplay(view)
  return agent ? t('display.label.agent', { agent: t(`agent.cli.${agent.cli}`) }) : t('display.label.other')
}

/** The name of a display session on screen: its programs, and the tab of the agent's launch while that is open. */
export function displayLabel(t: T, view: DisplayView | undefined): string {
  const agent = agentOfDisplay(view)
  const tab = agent?.terminal ? workspace.tabs.find((x) => x.session.id === agent.terminal && x.session.core === (view?.core ?? null)) : undefined
  return agent && tab ? t('display.label.agentTab', { agent: t(`agent.cli.${agent.cli}`), tab: tab.number }) : displayProgram(t, view)
}

function onPlace(p: DisplayShown): void {
  services.displayPlaces = [...services.displayPlaces.filter((x) => !(x.core === p.core && x.name === p.name)), ...(p.place === 'none' ? [] : [p])]
  if (p.place === 'tab') {
    openDesktopTab(p.name, 'display', p.core)
    return
  }
  const tab = displayTab(p.name, p.core)
  if (p.place === 'window' && tab) void closeTab(tab.key)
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
