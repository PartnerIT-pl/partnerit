// Where the keyboard goes when a panel or a view closes: back to what opened it. A button beside the menu of tools
// (TerminalWorkspace.vue) leaves the bar when it has nothing to count any more, for example "Approvals" after the last
// held command was decided; then the menu's button, which is always there and has the same entry, takes its place.
import { focusActiveTerminal } from './workspace'

/** The id of the button that opens the menu of tools. */
export const MENU_ID = 'tool-menu-button'

export function returnFocus(back: HTMLElement | null): void {
  if (back?.isConnected && back.getClientRects().length && !back.closest('.xterm')) back.focus()
  else if (back?.hasAttribute('data-beside-menu') && document.getElementById(MENU_ID)) document.getElementById(MENU_ID)!.focus()
  else focusActiveTerminal()
}
