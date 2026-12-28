// What the WebView would do by itself as a browser and what means nothing in this window: its context menu with Back,
// Forward, Stop and Reload, and the keys and mouse buttons that do the same. A reload would drop every open tab's view.
//
// The menu, by what is under the pointer or has the keyboard (the Menu key and Shift+F10 send the same event):
//   - a field that can be written in: the WebView's own menu. Only it can paste there, and in a field it has no navigation:
//     WebKit builds the menu of an editable place apart (ContextMenuController::populate), Chromium leaves the page's group
//     out (ContextMenuContentType, ITEM_GROUP_PAGE);
//   - a terminal: ours (ContentMenu.vue), unless its program takes the mouse. Then the click is the program's alone, and
//     Shift with the right button opens the menu, as in other terminals;
//   - selected text elsewhere: ours, with Copy. The engines' own also offer a web search or sharing, and a selection here can
//     be a server's output: it leaves the window only by the person's copy;
//   - anything else: none.
// A page in Chromium that a web panel shows is a picture here and has its own menu (desktop-session.ts).
import type { Terminal } from '@xterm/xterm'
import { shallowRef } from 'vue'

export type PageMenu = 'webview' | 'ours' | 'none'
export const menuFor = (at: { editable: boolean; selected: string }): PageMenu => (at.editable ? 'webview' : at.selected.trim() ? 'ours' : 'none')

export interface Pressed {
  key: string
  code: string
  ctrlKey: boolean
  shiftKey: boolean
  altKey: boolean
  metaKey: boolean
}
/** The key would reload the page or go through its history. On macOS Option with an arrow moves by a word in a field. */
export function browserKey(e: Pressed, at: { mac: boolean; field: boolean }): boolean {
  if (e.key === 'F5' || /^Browser(Back|Forward|Refresh|Stop|Home)$/.test(e.key)) return true
  // By the letter as well: with another layout (Dvorak) or from a program that sends keys, R is not where `code` says.
  if ((e.code === 'KeyR' || e.key.toLowerCase() === 'r') && !e.altKey && (at.mac ? e.metaKey : e.ctrlKey && !e.metaKey)) return true
  if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return at.mac && e.metaKey && (e.code === 'BracketLeft' || e.code === 'BracketRight')
  return e.altKey && !e.ctrlKey && !e.metaKey && !(at.mac && at.field)
}

/** What the menu is about and where it opens; ContentMenu.vue shows it. */
export const contentMenu = shallowRef<{ text: string; terminal: Terminal | null; x: number; y: number } | null>(null)

/** The program in the terminal gets the right click, and no menu opens over it. The keyboard's event is never the program's. */
export const forProgram = (e: { button: number; shiftKey: boolean }, term: { mouse: string; typed: boolean }): boolean => e.button === 2 && !e.shiftKey && term.typed && term.mouse !== 'none'

/** The right button or the Menu key in a terminal (TerminalPanel.vue). */
export function onTerminalContext(e: MouseEvent, terminal: Terminal): void {
  e.preventDefault()
  if (forProgram(e, { mouse: terminal.modes.mouseTrackingMode, typed: !terminal.options.disableStdin })) return
  contentMenu.value = { text: terminal.getSelection(), terminal, x: e.clientX, y: e.clientY }
}

type Field = HTMLInputElement | HTMLTextAreaElement
const fieldOf = (el: Element | null): Field | null => el?.closest<Field>('textarea, input:not([type=button], [type=checkbox], [type=radio], [type=submit], [type=reset], [type=file], [type=range], [type=color])') ?? null

/** The selected text the pointer is on. A selection elsewhere on the page is not what the person points at. */
function selectedAt(e: MouseEvent, field: Field | null): string {
  if (field) {
    if (field.type === 'password') return ''
    return field.value.slice(field.selectionStart ?? 0, field.selectionEnd ?? 0)
  }
  const s = window.getSelection()
  if (!s?.rangeCount || s.isCollapsed) return ''
  // The keyboard's event has no pointer behind it: its place is the engine's choice.
  const pointed = e.button !== 2 || [...s.getRangeAt(0).getClientRects()].some((r) => e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom)
  return pointed ? s.toString() : ''
}

function onContextMenu(e: MouseEvent): void {
  // The strip's tabs, terminals and remote desktops have menus of their own.
  if (e.defaultPrevented) return
  const el = e.target instanceof Element ? e.target : null
  const field = fieldOf(el)
  const editable = field ? !field.readOnly && !field.disabled : Boolean((el as HTMLElement | null)?.isContentEditable)
  const selected = selectedAt(e, field)
  const menu = menuFor({ editable, selected })
  if (menu === 'webview') return
  e.preventDefault()
  if (menu === 'ours') contentMenu.value = { text: selected, terminal: null, x: e.clientX, y: e.clientY }
}

const mac = /Mac/.test(globalThis.navigator?.platform ?? '')

/** Called once in every window that shows this page. The keys are kept from the WebView only: a terminal, a remote
 *  desktop and the window's shortcuts still get them, since nothing stops the event. */
export function dropBrowserDefaults(): void {
  // On the bubbling way, after the parts of the page that have a menu of their own.
  window.addEventListener('contextmenu', onContextMenu)
  window.addEventListener('keydown', (e) => {
    if (browserKey(e, { mac, field: Boolean(fieldOf(e.target instanceof Element ? e.target : null)) })) e.preventDefault()
  }, true)
  // The mouse's back and forward buttons.
  for (const type of ['mousedown', 'mouseup', 'auxclick'] as const) {
    window.addEventListener(type, (e) => {
      if (e.button === 3 || e.button === 4) e.preventDefault()
    }, true)
  }
}
