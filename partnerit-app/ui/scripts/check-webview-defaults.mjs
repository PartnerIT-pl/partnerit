// Runs the rules of src/webview-defaults.ts: which menu the right button and the Menu key give, and which keys are kept
// from the WebView because they would reload the page or go through its history.
// Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { browserKey, forProgram, menuFor } from '../src/webview-defaults.ts'

let failed = 0
let ran = 0
const is = (what, got, wanted) => {
  ran++
  if (got === wanted) return
  failed++
  console.log(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(wanted)}`)
}
const read = (file) => readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8')

is('a field keeps the menu of the WebView, which can paste', menuFor({ editable: true, selected: '' }), 'webview')
is('also with selected text in it', menuFor({ editable: true, selected: 'web-01' }), 'webview')
is('selected text can be copied', menuFor({ editable: false, selected: 'web-01' }), 'ours')
is('blank space is nothing to copy', menuFor({ editable: false, selected: ' \n' }), 'none')
is('a button, a tab, an empty place: no menu', menuFor({ editable: false, selected: '' }), 'none')

const right = { button: 2, shiftKey: false }
is('a terminal at a shell: our menu', forProgram(right, { mouse: 'none', typed: true }), false)
is('a program that takes the mouse gets the click', forProgram(right, { mouse: 'any', typed: true }), true)
is('Shift with the click opens the menu over it', forProgram({ button: 2, shiftKey: true }, { mouse: 'any', typed: true }), false)
is('so does the Menu key', forProgram({ button: 0, shiftKey: false }, { mouse: 'vt200', typed: true }), false)
is('a session the person only looks at: its program gets no clicks', forProgram(right, { mouse: 'any', typed: false }), false)

const press = (name) => {
  const parts = name.split('+')
  const key = parts.pop()
  const code = { r: 'KeyR', t: 'KeyT', w: 'KeyW', c: 'KeyC', '[': 'BracketLeft', ']': 'BracketRight' }[key] ?? key
  return { key, code, ctrlKey: parts.includes('Ctrl'), shiftKey: parts.includes('Shift'), altKey: parts.includes('Alt'), metaKey: parts.includes('Meta') }
}
const pc = { mac: false, field: false }
const mac = { mac: true, field: false }
for (const k of ['F5', 'Ctrl+F5', 'Shift+F5', 'Ctrl+r', 'Ctrl+Shift+r', 'Alt+ArrowLeft', 'Alt+ArrowRight', 'BrowserBack', 'BrowserForward', 'BrowserRefresh']) is(`${k} is kept from the WebView`, browserKey(press(k), pc), true)
is('Ctrl+R by its letter, wherever the layout has it', browserKey({ ...press('Ctrl+r'), code: '' }, pc), true)
for (const k of ['r', 'Alt+r', 'ArrowLeft', 'Ctrl+ArrowLeft', 'Ctrl+Alt+ArrowLeft', 'Ctrl+Shift+t', 'Ctrl+Shift+w', 'Ctrl+c', 'F6', 'F2']) is(`${k} is not`, browserKey(press(k), pc), false)
for (const k of ['Meta+r', 'Meta+[', 'Meta+]', 'Alt+ArrowLeft']) is(`macOS: ${k} is kept from the WebView`, browserKey(press(k), mac), true)
is('macOS: Option with an arrow moves by a word in a field', browserKey(press('Alt+ArrowLeft'), { mac: true, field: true }), false)
is('macOS: Ctrl+R belongs to the terminal alone', browserKey(press('Ctrl+r'), mac), false)

// Every window that shows the page: the call is made before the page is told apart, and each root has the menu.
is('main.ts installs it before it chooses what the window shows', read('main.ts').indexOf('\ndropBrowserDefaults()') > 0 && read('main.ts').indexOf('\ndropBrowserDefaults()') < read('main.ts').indexOf('createApp('), true)
for (const root of ['App.vue', 'components/DisplayWindow.vue']) is(`${root} has the menu of selected text`, read(root).includes('<ContentMenu />'), true)
// The clipboard is read for one entry of one menu.
const readers = ['webview-defaults.ts', 'terminal-session.ts', 'components/TerminalPanel.vue', 'desktop-session.ts'].filter((f) => read(f).includes('readClipboard'))
is('nothing but the menu reads the clipboard', readers.join(), '')
is('and there only a click does', read('components/ContentMenu.vue').split('readClipboard()').length, 2)
is('nothing stops the keys from reaching the page', /stop(Immediate)?Propagation\(/.test(read('webview-defaults.ts')), false)

console.log(failed ? `${failed} of ${ran} failed` : `the WebView's own menu and keys OK: ${ran} cases`)
process.exit(failed ? 1 : 0)
