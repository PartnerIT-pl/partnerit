// Dependency-free checks: the two UI catalogues have identical key sets, every route and kind of secret of the Rust
// sources has a name (secret-names.mjs), and the locale resolution function gives the expected result for the shared
// table of inputs (the same table as in crates/i18n/src/lib.rs). Run with `npm run check:i18n`.
import { readFileSync } from 'node:fs'
import { resolveLocale } from '../src/resolve-locale.mjs'
import { auditKinds } from './audit-kinds.mjs'
import { UAC_PROMPTS, UAC_SILENT_TEXTS, UAC_TEXTS, uacText, uacWords } from '../src/uac-prompt.ts'
import { incidentRoutes, secretKinds } from './secret-names.mjs'

const root = new URL('../src/locales/', import.meta.url)
const load = (name) => JSON.parse(readFileSync(new URL(name, root), 'utf8'))

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) =>
    value !== null && typeof value === 'object' ? flatten(value, `${prefix}${key}.`) : [`${prefix}${key}`],
  )
}

let failed = false
const fail = (message) => {
  console.error(`FAIL: ${message}`)
  failed = true
}

// The same key twice in one object: JSON keeps the last one without a word, and the first text is gone from the page.
const keysIn = (v) => (v !== null && typeof v === 'object' ? Object.values(v).reduce((n, x) => n + 1 + keysIn(x), 0) : 0)
for (const name of ['en.json', 'pl.json']) {
  const written = [...readFileSync(new URL(name, root), 'utf8').matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)].filter((m) => m[1]).length
  if (written !== keysIn(load(name))) fail(`${name}: a key stands twice in the same object`)
}

const en = new Set(flatten(load('en.json')))
const pl = new Set(flatten(load('pl.json')))
for (const key of en) if (!pl.has(key)) fail(`key "${key}" is missing in pl.json`)
for (const key of pl) if (!en.has(key)) fail(`key "${key}" is missing in en.json`)

// vue-i18n reads a bare "@" as a link to another message and fails to draw the component that shows the text (the
// dialog of a VNC way in did): in a text it is written {'@'}.
const values = (obj, prefix = '') =>
  Object.entries(obj).flatMap(([key, value]) => (value !== null && typeof value === 'object' ? values(value, `${prefix}${key}.`) : [[`${prefix}${key}`, value]]))
for (const file of ['en.json', 'pl.json'])
  for (const [key, text] of values(load(file))) if (text.replaceAll("{'@'}", '').includes('@')) fail(`${file}: "${key}" has an "@" that is not written {'@'}`)

for (const route of incidentRoutes()) if (!en.has(`audit.route.${route}`)) fail(`the route "${route}" of an incident has no name (audit.route)`)
for (const kind of auditKinds()) if (!en.has(`audit.kind.${kind}`)) fail(`the kind of audit record "${kind}" is written by the application and has no name (audit.kind)`)
for (const kind of secretKinds()) if (!en.has(`registry.report.secrets.kinds.${kind}`)) fail(`the kind of secret "${kind}" has no name (registry.report.secrets.kinds)`)

// The words of an installation through Windows' UAC, for every prompt Windows may show (src/uac-prompt.ts).
for (const p of UAC_PROMPTS)
  for (const key of [...UAC_TEXTS.map((x) => uacText(x, p)), ...UAC_SILENT_TEXTS.map((x) => uacWords(x, p))]) if (!en.has(key)) fail(`"${key}" is missing: the page needs it for the UAC prompt "${p}"`)

const polish = ['pl', 'pl-PL', 'pl_PL', 'pl_PL.UTF-8', 'PL_pl', 'pl_PL@euro', 'PL', 'pl.UTF-8', 'pl-Latn-PL']
const english = [
  'en', 'en-US', 'en_US.UTF-8', 'de_DE.UTF-8', 'C', 'POSIX', 'C.UTF-8', '', 'plt_XX', 'pls', 'p', 'p_PL',
  'fr-PL', '_pl', '-pl', 'ceb', undefined, null,
]
for (const tag of polish) if (resolveLocale(tag) !== 'pl') fail(`${JSON.stringify(tag)} should resolve to pl`)
for (const tag of english) if (resolveLocale(tag) !== 'en') fail(`${JSON.stringify(tag)} should resolve to en`)

if (failed) process.exit(1)
console.log(`i18n OK: ${en.size} keys in both catalogues, ${polish.length + english.length} resolution cases`)
