// Runs src/kitty-keyboard.ts: the key encoder of the kitty keyboard protocol, the stacks of flags, the handlers that
// mirror them from a program's output, and that the supported flags agree with the core's (crates/pty/src/screen.rs).
// Needs a Node that runs TypeScript files (22.18 or later); the file imports only types of xterm.js.
import { readFileSync } from 'node:fs'
import { KEY_FLAGS_DEPTH, KEY_FLAGS_SUPPORTED, KeyFlagStacks, attachKittyKeyboard, encodeKey } from '../src/kitty-keyboard.ts'

let failed = 0
const eq = (name, got, want) => {
  const g = JSON.stringify(got)
  const w = JSON.stringify(want)
  if (g !== w) {
    failed++
    console.error(`FAIL ${name}: got ${g}, want ${w}`)
  }
}

const key = (k, code, mods = '', extra = {}) => ({
  key: k,
  code,
  ctrlKey: mods.includes('C'),
  altKey: mods.includes('A'),
  shiftKey: mods.includes('S'),
  metaKey: mods.includes('M'),
  ...extra,
})
const ESC = '\x1b'

// [case, event, bytes under flag 1 (null: left to xterm)]
const ENCODE = [
  ['Enter', key('Enter', 'Enter'), null],
  ['Shift+Enter', key('Enter', 'Enter', 'S'), `${ESC}[13;2u`],
  ['Ctrl+Enter', key('Enter', 'Enter', 'C'), `${ESC}[13;5u`],
  ['Alt+Enter', key('Enter', 'Enter', 'A'), `${ESC}[13;3u`],
  ['Shift+Alt+Enter', key('Enter', 'Enter', 'SA'), `${ESC}[13;4u`],
  ['keypad Enter with Shift', key('Enter', 'NumpadEnter', 'S'), `${ESC}[13;2u`],
  ['Tab', key('Tab', 'Tab'), null],
  ['Shift+Tab', key('Tab', 'Tab', 'S'), `${ESC}[9;2u`],
  ['Ctrl+Tab', key('Tab', 'Tab', 'C'), `${ESC}[9;5u`],
  ['Backspace', key('Backspace', 'Backspace'), null],
  ['Ctrl+Backspace', key('Backspace', 'Backspace', 'C'), `${ESC}[127;5u`],
  ['Alt+Backspace', key('Backspace', 'Backspace', 'A'), `${ESC}[127;3u`],
  ['Escape', key('Escape', 'Escape'), `${ESC}[27u`],
  ['Shift+Escape', key('Escape', 'Escape', 'S'), `${ESC}[27;2u`],
  ['a', key('a', 'KeyA'), null],
  ['Shift+a', key('A', 'KeyA', 'S'), null],
  ['Ctrl+c', key('c', 'KeyC', 'C'), `${ESC}[99;5u`],
  ['Ctrl+Shift+e', key('E', 'KeyE', 'CS'), `${ESC}[101;6u`],
  ['Alt+x', key('x', 'KeyX', 'A'), `${ESC}[120;3u`],
  ['Shift+Alt+x', key('X', 'KeyX', 'SA'), `${ESC}[120;4u`],
  ['Ctrl+Alt+x', key('x', 'KeyX', 'CA'), `${ESC}[120;7u`],
  ['Ctrl+1', key('1', 'Digit1', 'C'), `${ESC}[49;5u`],
  ['Ctrl+Shift+1 (key gives !)', key('!', 'Digit1', 'CS'), `${ESC}[49;6u`],
  ['Alt+[', key('[', 'BracketLeft', 'A'), `${ESC}[91;3u`],
  ['Ctrl+Space', key(' ', 'Space', 'C'), `${ESC}[32;5u`],
  ['Shift+Space', key(' ', 'Space', 'S'), null],
  ['Ctrl+Caps Lock letter (key A without Shift)', key('A', 'KeyA', 'C'), `${ESC}[97;5u`],
  ['Polish AltGr letter (AltGraph state)', key('ą', 'KeyA', 'CA', { getModifierState: (m) => m === 'AltGraph' }), null],
  ['Polish AltGr letter on Windows (Ctrl+Alt)', key('ą', 'KeyA', 'CA'), null],
  ['Polish letter typed directly', key('ż', 'KeyZ'), null],
  ['Ctrl with a Cyrillic letter', key('ф', 'KeyA', 'C'), `${ESC}[1092;5u`],
  ['a composition', key('Dead', 'Quote', '', { isComposing: true }), null],
  ['an input method key', key('Process', 'KeyA', 'C', { keyCode: 229 }), null],
  ['Meta+c', key('c', 'KeyC', 'M'), null],
  ['Meta+Enter', key('Enter', 'Enter', 'M'), null],
  ['Arrow up', key('ArrowUp', 'ArrowUp'), null],
  ['Ctrl+Arrow up', key('ArrowUp', 'ArrowUp', 'C'), null],
  ['F5', key('F5', 'F5'), null],
  ['Shift alone', key('Shift', 'ShiftLeft', 'S'), null],
  ['Ctrl alone', key('Control', 'ControlLeft', 'C'), null],
]
for (const [name, ev, want] of ENCODE) {
  eq(name, encodeKey(ev, 1), want)
  // No flags: every key is xterm's, as before the protocol.
  eq(`${name}, no flags`, encodeKey(ev, 0), null)
}

// The stacks.
{
  const s = new KeyFlagStacks()
  eq('empty', s.current(false), 0)
  s.push(false, 31)
  eq('push keeps only the supported flags', s.current(false), KEY_FLAGS_SUPPORTED)
  s.push(false, 0)
  eq('push 0', s.current(false), 0)
  s.pop(false, 0)
  eq('pop with the parameter left out pops one', s.current(false), 1)
  s.set(false, 1, 3)
  eq('set mode 3 removes', s.current(false), 0)
  s.set(false, 1, 2)
  eq('set mode 2 adds', s.current(false), 1)
  s.set(false, 0, 1)
  eq('set mode 1 replaces', s.current(false), 0)
  s.pop(false, 99)
  eq('pop past the bottom empties', s.main.length, 0)
  s.set(false, 1, 1)
  eq('set on an empty stack makes an entry', [s.main, s.current(false)], [[1], 1])
  eq('the alternate screen has its own stack', s.current(true), 0)
  s.push(true, 1)
  eq('alternate push', [s.current(true), s.current(false)], [1, 1])
  s.enterAlternate()
  eq('entering the alternate screen empties its stack', [s.current(true), s.current(false)], [0, 1])
  for (let i = 0; i < KEY_FLAGS_DEPTH; i++) s.push(false, 1)
  s.push(false, 0)
  eq('a full stack drops its oldest entry', [s.main.length, s.current(false)], [KEY_FLAGS_DEPTH, 0])
  s.reset()
  eq('reset empties both', [s.main.length, s.alternate.length], [0, 0])
}

// The handlers, driven the way xterm's parser calls them.
{
  const csi = new Map()
  const esc = new Map()
  const buffer = { active: { type: 'normal' } }
  const term = {
    parser: {
      registerCsiHandler: (id, cb) => (csi.set(`${id.prefix ?? ''}${id.final}`, cb), { dispose() {} }),
      registerEscHandler: (id, cb) => (esc.set(id.final, cb), { dispose() {} }),
    },
    buffer,
  }
  const s = attachKittyKeyboard(term)
  eq('push is taken', csi.get('>u')([1]), true)
  eq('after push', s.current(false), 1)
  eq('query is taken without an answer', csi.get('?u')([0]), true)
  eq('pop', (csi.get('<u')([0]), s.current(false)), 0)
  eq('set with mode', (csi.get('=u')([1, 1]), s.current(false)), 1)
  eq('set without mode replaces', (csi.get('=u')([0]), s.current(false)), 0)
  csi.get('>u')([1])
  // Switch to the alternate screen: the handler runs before xterm switches and lets xterm go on.
  eq('?1049h left to xterm', csi.get('?h')([1049]), false)
  buffer.active.type = 'alternate'
  eq('alternate starts empty', s.current(true), 0)
  csi.get('>u')([1])
  eq('alternate push leaves the main stack', [s.current(true), s.main], [1, [0, 1]])
  csi.get('?h')([1049])
  eq('?1049h while already there keeps the stack', s.current(true), 1)
  buffer.active.type = 'normal'
  eq('back on the main screen', s.current(false), 1)
  eq('other private modes are xterm\'s', [csi.get('?h')([2004]), s.alternate.length], [false, 1])
  eq('ESC c left to xterm', esc.get('c')(), false)
  eq('ESC c resets', [s.main.length, s.alternate.length], [0, 0])
}

// The core answers with the same supported flags.
{
  const core = readFileSync(new URL('../../crates/pty/src/screen.rs', import.meta.url), 'utf8')
  const m = core.match(/pub const KEY_FLAGS_SUPPORTED: u8 = (\d+);/)
  eq('the core supports the same flags', m && Number(m[1]), KEY_FLAGS_SUPPORTED)
  const d = core.match(/const KEY_FLAGS_DEPTH: usize = (\d+);/)
  eq('the core keeps stacks as deep', d && Number(d[1]), KEY_FLAGS_DEPTH)
}

if (failed) {
  console.error(`check-kitty-keyboard: ${failed} failed`)
  process.exit(1)
}
console.log(`check-kitty-keyboard: ${ENCODE.length * 2} encodings, the stacks, the handlers and the core's flags agree`)
