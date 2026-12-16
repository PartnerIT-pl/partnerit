// The sentences of a failed RDP or VNC connection that the page knows by their fixed words (src/connect-errors.ts): each
// is still written by the Rust client, and has its catalogue entry. A sentence changed there without the page would
// otherwise fall back to English unnoticed. Needs a Node that runs TypeScript files (Node 22.18 or later).
import { readFileSync } from 'node:fs'
import { KNOWN } from '../src/connect-errors.ts'

const crates = new URL('../../crates/', import.meta.url)
// A Windows checkout has CRLF line ends; a `\` at the end of a line joins a Rust string literal.
const read = (path) => readFileSync(new URL(path, crates), 'utf8').replace(/\r\n/g, '\n').replace(/\\\n\s*/g, '')
// As the managers send it: "RDP connection to <target> failed: <sentence>".
const sentences = ['rdp/src/error.rs', 'vnc/src/error.rs'].flatMap((f) => [...read(f).matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => `failed: ${m[1]}`))
const catalogue = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8')).connect.error

const wrong = []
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
