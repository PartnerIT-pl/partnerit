// The sentences of a failed RDP or VNC connection that the page knows by their fixed words (src/connect-errors.ts): each
// is still written by the Rust client, and has its catalogue entry. A sentence changed there without the page would
// otherwise fall back to English unnoticed. Needs a Node that runs TypeScript files (Node 22.18 or later).
import { readFileSync } from 'node:fs'
import { connectError, KNOWN } from '../src/connect-errors.ts'

const crates = new URL('../../crates/', import.meta.url)
// A Windows checkout has CRLF line ends; a `\` at the end of a line joins a Rust string literal.
const read = (path) => readFileSync(new URL(path, crates), 'utf8').replace(/\r\n/g, '\n').replace(/\\\n\s*/g, '')
// As the managers send it: "RDP connection to <target> failed: <sentence>".
const sentences = ['rdp/src/error.rs', 'rdp/src/limits.rs', 'vnc/src/error.rs', 'vnc/src/connect.rs', 'vnc/src/session.rs'].flatMap((f) => [...read(f).matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => `failed: ${m[1]}`))
const texts = (l) => JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).connect.error
const catalogue = texts('en')

const wrong = []
// Whole failures as the page gets them: the key, and what the sentence names in both languages.
const WHOLE = [
  ['VNC connection to 127.0.0.1:5901 failed: refused: another account of this computer listens on that port (bob, user id 1001); nothing was sent to it and no password was asked for. Tell the user which account it is.', 'foreignListener', { account: 'bob, user id 1001' }],
  ['VNC connection to 192.0.2.60:5900 failed: protocol error: the server announced a desktop size this VNC client does not open: it opens up to 8,294,400 pixels (3840x2160), each side up to 8192', 'desktopSizeVnc', {}],
  ['RDP connection to 192.0.2.60:3389 failed: protocol error: the server set a desktop of 16384x8192 pixels; this client opens one of at most 67108864 pixels', 'desktopTooLarge', { size: '16384x8192' }],
]
for (const [detail, key, named] of WHOLE) {
  const got = connectError(detail)
  if (got?.key !== key || JSON.stringify(got.named) !== JSON.stringify(named)) wrong.push(`"${detail}" is read as ${JSON.stringify(got)}, expected ${key} with ${JSON.stringify(named)}`)
  for (const l of ['en', 'pl']) for (const n of Object.keys(named)) if (!texts(l)[key]?.includes(`{${n}}`)) wrong.push(`${l}: connect.error.${key} does not name the ${n}`)
}
// The VNC sentence stands for an empty desktop too: its text may not call the desktop too large only.
for (const [l, empty] of [['en', /empty/], ['pl', /pusty/]]) if (!empty.test(texts(l).desktopSizeVnc ?? '')) wrong.push(`${l}: connect.error.desktopSizeVnc does not name the empty desktop`)
for (const [re, key] of KNOWN) {
  for (const part of re.source.split('|')) if (!sentences.some((s) => new RegExp(part).test(s))) wrong.push(`no sentence of the RDP or VNC client matches /${part}/ (${key})`)
  if (!catalogue[key]) wrong.push(`connect.error.${key} is missing`)
}
for (const key of Object.keys(catalogue)) if (!KNOWN.some(([, k]) => k === key)) wrong.push(`connect.error.${key} belongs to no known sentence`)
if (wrong.length) {
  for (const w of wrong) console.error(`FAIL: ${w}`)
  process.exit(1)
}
console.log(`connect errors OK: ${KNOWN.length} known sentences`)
