// The keyboard model of the workspace.
//
// The terminal keeps its keys: Tab, Escape, the function keys and every Ctrl or Alt combination a program uses go to
// the program. The window takes only what terminal emulators conventionally leave free: Ctrl+Shift with a letter,
// Ctrl+Page Up/Down and Ctrl+F6. Outside a terminal, F6 also moves between the regions of the window (tab strip,
// toolbar, side panel, main area, status bar), as in other desktop applications; of two tabs shown together each is a
// stop of its own; a question that waits for the
// person to stop typing (question-turn.ts) comes first. Escape closes the overlay
// that has the keyboard and gives it back to where it came from (or to the terminal). No shortcut decides an approval.
// While a modal dialog is open, no shortcut runs: the dialog has the keyboard. Only Ctrl+F6 opens the question that the dialog
// says waits (ModalDialog.vue).
//
// In a window of tabs (tab-moves.ts) the same shortcuts work: those that open a panel, a view or a new tab open it in the
// main window, which has them, and bring that window forward.
import { closeTabByPerson } from './agent-programs'
import { activate, activateNeighbour, activeTab, canSearch, desktopControllable, focusActiveTerminal, isShown, searchTerminal, shownKeys, split, toggleDesktopControl, toggleSplit, twoShown, workspace } from './workspace'
import { newTerminal, side, startAgent, toggleSide, toggleView, ui, view } from './panels'
import { syncShown } from './services'
import { connectFromHere } from './access'
import { heldShortcut } from './held-shortcut'
import { openQuestion, turn, waitsCalmly } from './question-turn'
import { inMain } from './tab-moves'
import { isTabWindow } from './window-kind'

export interface Shortcut {
  id: string
  /** Key names as shown to the user. */
  keys: string[]
  match: (e: KeyboardEvent) => boolean
  run: () => void
  /** Also runs while the keyboard is in a terminal (default true). */
  inTerminal?: boolean
  /** False while what the shortcut opens does not exist (the synchronisation in the standalone work mode): the key
   *  then goes to the terminal like any other, and the list of shortcuts leaves the row out. */
  available?: () => boolean
}

const only = (e: KeyboardEvent, ctrl: boolean, shift: boolean) => e.ctrlKey === ctrl && e.shiftKey === shift && !e.altKey && !e.metaKey
const ctrlShift = (code: string) => (e: KeyboardEvent) => only(e, true, true) && e.code === code

function closeActiveTab(): void {
  if (workspace.activeKey !== null) void closeTabByPerson(workspace.activeKey)
}

function switchTab(step: 1 | -1): void {
  if (activateNeighbour(step)) requestAnimationFrame(() => focusActiveTerminal())
}

/** The keyboard was in a pane that has gone, or in a view that a tab has taken the place of: the pane worked in takes it. */
function afterSplit(): void {
  requestAnimationFrame(() => {
    const now = document.activeElement
    if (!now || now === document.body || now.getClientRects().length === 0) focusActiveTerminal()
  })
}

/** From one of two panes to the other: forward from the first, backward from the second. */
function otherPane(step: 1 | -1): boolean {
  if (!twoShown()) return false
  const key = Number(document.activeElement?.closest('.term-panel')?.id.replace('panel-', '') || workspace.activeKey)
  const next = shownKeys.value[shownKeys.value.indexOf(key) + step]
  if (next === undefined || !isShown(next)) return false
  activate(next)
  return focusActiveTerminal()
}

export const SHORTCUTS: Shortcut[] = [
  { id: 'newTerminal', keys: ['Ctrl', 'Shift', 'T'], match: ctrlShift('KeyT'), run: newTerminal },
  { id: 'startAgent', keys: ['Ctrl', 'Shift', 'N'], match: ctrlShift('KeyN'), run: startAgent },
  { id: 'closeTab', keys: ['Ctrl', 'Shift', 'W'], match: ctrlShift('KeyW'), run: closeActiveTab },
  { id: 'nextTab', keys: ['Ctrl', 'Page Down'], match: (e) => only(e, true, false) && e.key === 'PageDown', run: () => switchTab(1) },
  { id: 'previousTab', keys: ['Ctrl', 'Page Up'], match: (e) => only(e, true, false) && e.key === 'PageUp', run: () => switchTab(-1) },
  { id: 'split', keys: ['Ctrl', 'Shift', 'E'], match: ctrlShift('KeyE'), run: () => (toggleSplit(), afterSplit()) },
  { id: 'approvals', keys: ['Ctrl', 'Shift', 'A'], match: ctrlShift('KeyA'), run: () => toggleSide('approvals') },
  { id: 'sessions', keys: ['Ctrl', 'Shift', 'S'], match: ctrlShift('KeyS'), run: () => toggleSide('sessions') },
  { id: 'audit', keys: ['Ctrl', 'Shift', 'L'], match: ctrlShift('KeyL'), run: () => toggleView('audit') },
  { id: 'incidents', keys: ['Ctrl', 'Shift', 'X'], match: ctrlShift('KeyX'), run: () => toggleView('incidents') },
  { id: 'issues', keys: ['Ctrl', 'Shift', 'I'], match: ctrlShift('KeyI'), run: () => toggleView('issues') },
  { id: 'knowledge', keys: ['Ctrl', 'Shift', 'K'], match: ctrlShift('KeyK'), run: () => toggleView('kb') },
  { id: 'connect', keys: ['Ctrl', 'Shift', 'O'], match: ctrlShift('KeyO'), run: () => (isTabWindow() ? inMain({ open: 'connect' }) : connectFromHere()) },
  { id: 'sync', keys: ['Ctrl', 'Shift', 'Y'], match: ctrlShift('KeyY'), run: () => toggleSide('sync'), available: syncShown },
  // Only while a session that agents use is shown (a remote desktop, a page, the view of an SSH session): otherwise,
  // also in the person's own terminal, the key goes to the terminal like any other. Also the way out of a desktop whose
  // keys all go to the session.
  { id: 'desktopControl', keys: ['Ctrl', 'Shift', 'D'], match: ctrlShift('KeyD'), run: toggleDesktopControl, available: desktopControllable },
  // The active terminal's own search (terminal-search.ts). Without a terminal in front the key goes where it would.
  { id: 'search', keys: ['Ctrl', 'Shift', 'F'], match: ctrlShift('KeyF'), run: searchTerminal, available: () => view() === null && canSearch(activeTab()) },
  { id: 'nextRegion', keys: ['Ctrl', 'F6'], match: (e) => e.key === 'F6' && !e.shiftKey && !e.altKey && !e.metaKey && (e.ctrlKey || !inTerminal()), run: () => moveRegion(1) },
  { id: 'previousRegion', keys: ['Ctrl', 'Shift', 'F6'], match: (e) => e.key === 'F6' && e.shiftKey && !e.altKey && !e.metaKey && (e.ctrlKey || !inTerminal()), run: () => moveRegion(-1) },
  { id: 'shortcuts', keys: ['Ctrl', 'Shift', '?'], match: ctrlShift('Slash'), run: () => (ui.shortcutsOpen = true) },
]

/** The shortcuts that exist now, for the list the user reads. */
export const shortcutsAvailable = (): Shortcut[] => SHORTCUTS.filter((s) => s.available?.() !== false)

/** "Ctrl+Shift+T": for tooltips and the shortcuts list. */
export function keysOf(id: string): string {
  return SHORTCUTS.find((s) => s.id === id)?.keys.join('+') ?? ''
}

/** Of two tabs on screen, the one without the keyboard: the shortcut that brings the keyboard to it, for the words that say where
 *  the keyboard is. Null for the pane that is worked in and for a tab shown alone. */
export const keysBack = (key: number): string | null =>
  twoShown() && isShown(key) && key !== workspace.activeKey ? keysOf(split.pair?.first === key ? 'previousTab' : 'nextTab') : null

/** The label with its shortcut, as a tooltip shows it. */
export const withKeys = (label: string, id: string) => `${label} (${keysOf(id)})`

/** The keyboard is in a terminal, or in a remote desktop whose keys go to the session (the user has control). */
export function inTerminal(): boolean {
  return Boolean((document.activeElement as HTMLElement | null)?.closest('.xterm, .desktop-canvas[data-control=user]'))
}

function modalOpen(): boolean {
  try {
    return document.querySelector('dialog:modal') !== null
  } catch {
    return document.querySelector('dialog[open]') !== null
  }
}

// ---- regions (F6)

const REGIONS = ['tabs', 'toolbar', 'side', 'main', 'status'] as const
type Region = (typeof REGIONS)[number]

function visible(el: Element | null): el is HTMLElement {
  return !!el && (el as HTMLElement).getClientRects().length > 0
}

/** Focuses the entry point of a region; false when the region is not on screen. */
function enter(r: Region): boolean {
  const root = [...document.querySelectorAll<HTMLElement>(`[data-region=${r}]`)].find((el) => visible(el))
  if (!root) return false
  if (r === 'main') {
    if (view()) {
      const heading = [...root.querySelectorAll<HTMLElement>('.main-view')].find((v) => visible(v))?.querySelector<HTMLElement>('h2')
      heading?.focus()
      return Boolean(heading)
    }
    return focusActiveTerminal()
  }
  if (r === 'side') {
    const heading = root.querySelector<HTMLElement>('h2')
    heading?.focus()
    return Boolean(heading) && side() !== null
  }
  const target =
    root.querySelector<HTMLElement>('[aria-selected=true], [data-region-entry]') ??
    root.querySelector<HTMLElement>('[tabindex="0"]') ??
    root.querySelector<HTMLElement>('button, [tabindex]')
  if (!visible(target)) return false
  target.focus()
  return true
}

export function moveRegion(step: 1 | -1): void {
  // A question that has left the keyboard to what the person types comes first (question-turn.ts).
  if (turn.calm) return openQuestion()
  const here = (document.activeElement as HTMLElement | null)?.closest('[data-region]')?.getAttribute('data-region') as Region | null
  if (here === 'main' && otherPane(step)) return
  let i = here ? REGIONS.indexOf(here) : -1
  for (let n = 0; n < REGIONS.length; n++) {
    i = (i + step + REGIONS.length) % REGIONS.length
    if (enter(REGIONS[i])) return
  }
}

// ---- the handler

const shortcut = heldShortcut()

function onKey(e: KeyboardEvent): void {
  if (e.isComposing) return
  if (shortcut.repeated(e)) return
  if (modalOpen()) {
    if (!waitsCalmly.value || !SHORTCUTS.find((s) => s.id === 'nextRegion')?.match(e)) return
    shortcut.ran(e)
    openQuestion()
    return
  }
  for (const s of SHORTCUTS) {
    if (!s.match(e) || s.available?.() === false) continue
    shortcut.ran(e)
    s.run()
    return
  }
}

/** Installs the window's shortcuts (capture phase, ahead of the terminal); returns the uninstall function. */
export function installShortcuts(): () => void {
  window.addEventListener('keydown', onKey, true)
  return () => window.removeEventListener('keydown', onKey, true)
}
