// Dependency-free check of the server's two catalogues and of their use by the pages:
//
//   1. the English and the Polish catalogue have identical key sets;
//   2. a message names the same placeholders in both languages;
//   3. every key the pages name literally exists (`t('a.b')`, `label: 'a.b'`), and so does at least one key under
//      every prefix the pages build a key from (`t(`a.${x}`)`, `label('a', x)`, `group="a"`);
//   4. every key of the catalogues is used by a page or by the server (`tServer`), so that removed interface text
//      does not stay behind untranslated and unread;
//   5. every route of an incident and every kind of secret that the application writes has a name, the same words as in
//      the window, and the filters offer every route. This part reads partnerit-app and is left out, with a line that
//      says so, where only the server's directory exists (the container image's build).
//
// Run with `npm run check:i18n`.
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = new URL('../i18n/locales/', import.meta.url)
const load = (name) => JSON.parse(readFileSync(new URL(name, root), 'utf8'))

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) =>
    value !== null && typeof value === 'object' ? flatten(value, `${prefix}${key}.`) : [[`${prefix}${key}`, value]],
  )
}

const en = new Map(flatten(load('en.json')))
const pl = new Map(flatten(load('pl.json')))
const failures = [
  ...[...en.keys()].filter((key) => !pl.has(key)).map((key) => `"${key}" is missing in pl.json`),
  ...[...pl.keys()].filter((key) => !en.has(key)).map((key) => `"${key}" is missing in en.json`),
]

const placeholders = (text) => [...String(text).matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort().join(',')
for (const [key, text] of en) {
  if (pl.has(key) && placeholders(text) !== placeholders(pl.get(key))) failures.push(`"${key}" names other placeholders in pl.json than in en.json`)
}

function sources(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) return sources(path)
    return /\.(vue|ts)$/.test(entry.name) ? [path] : []
  })
}

const base = fileURLToPath(new URL('..', import.meta.url))
const used = new Set()
const prefixes = new Set()
for (const file of [...sources(join(base, 'app')), ...sources(join(base, 'server'))]) {
  const text = readFileSync(file, 'utf8')
  const where = file.slice(base.length)
  // A literal key: t('a.b'), tServer('a.b'), te('a.b'), and a key kept in data (label: 'nav.x', key: 'login.x').
  for (const match of text.matchAll(/\b(?:t|te|tServer)\(\s*'([A-Za-z0-9_.-]+)'/g)) used.add(`${match[1]}\u0000${where}`)
  for (const match of text.matchAll(/'((?:[a-z][A-Za-z0-9]*)(?:\.[A-Za-z0-9_-]+)+)'/g)) if (en.has(match[1])) used.add(`${match[1]}\u0000${where}`)
  // A built key: t(`a.b.${x}`), label('a', x), group="a".
  for (const match of text.matchAll(/\b(?:t|te)\(\s*`([A-Za-z0-9_.-]+\.)\$\{/g)) prefixes.add(`${match[1]}\u0000${where}`)
  for (const match of text.matchAll(/\blabel\(\s*'([A-Za-z0-9_.-]+)'\s*,/g)) prefixes.add(`${match[1]}.\u0000${where}`)
  for (const match of text.matchAll(/\bgroup="([A-Za-z0-9_.-]+)"/g)) prefixes.add(`${match[1]}.\u0000${where}`)
  for (const match of text.matchAll(/\bcatalogue:\s*'([A-Za-z0-9_.-]+)'/g)) prefixes.add(`${match[1]}.\u0000${where}`)
}

const usedKeys = new Set()
for (const entry of used) {
  const [key, where] = entry.split('\u0000')
  usedKeys.add(key)
  if (!en.has(key)) failures.push(`"${key}" is used in ${where} and is in neither catalogue`)
}
const usedPrefixes = new Set()
for (const entry of prefixes) {
  const [prefix, where] = entry.split('\u0000')
  usedPrefixes.add(prefix)
  if (![...en.keys()].some((key) => key.startsWith(prefix))) failures.push(`no key starts with "${prefix}" (built in ${where})`)
}
for (const key of en.keys()) {
  if (usedKeys.has(key) || [...usedPrefixes].some((prefix) => key.startsWith(prefix))) continue
  failures.push(`"${key}" is in the catalogues and is not used by any page`)
}

const windowUi = new URL('../../partnerit-app/ui/', import.meta.url)
let names = 'the names of routes and kinds of secret not compared: no partnerit-app here'
if (existsSync(windowUi)) {
  const { incidentRoutes, secretKinds } = await import(new URL('scripts/secret-names.mjs', windowUi))
  const { auditKinds } = await import(new URL('scripts/audit-kinds.mjs', windowUi))
  const routes = incidentRoutes()
  const kinds = secretKinds()
  const recordKinds = auditKinds()
  const listedKinds = /AUDIT_KINDS = \[([^\]]*)\]/.exec(readFileSync(join(base, 'app/utils/kinds.ts'), 'utf8'))?.[1] ?? ''
  for (const kind of recordKinds) if (!listedKinds.includes(`'${kind}'`)) failures.push(`the kind of audit record "${kind}" is not in AUDIT_KINDS (app/utils/kinds.ts)`)
  const offered = /INCIDENT_ROUTES = \[([^\]]*)\]/.exec(readFileSync(join(base, 'app/utils/kinds.ts'), 'utf8'))?.[1] ?? ''
  for (const route of routes) if (!offered.includes(`'${route}'`)) failures.push(`the route "${route}" is not in INCIDENT_ROUTES (app/utils/kinds.ts)`)
  for (const [language, own] of [['en', en], ['pl', pl]]) {
    const theirs = new Map(flatten(JSON.parse(readFileSync(new URL(`src/locales/${language}.json`, windowUi), 'utf8'))))
    // The window writes a route inside a sentence, the server at the start of a cell.
    const same = (a, b) => a?.toLowerCase() === b?.toLowerCase()
    for (const [group, windowGroup, list] of [['route', 'audit.route', routes], ['secretType', 'registry.report.secrets.kinds', kinds], ['auditKind', 'audit.kind', recordKinds]]) {
      for (const value of list) {
        const [here, there] = [own.get(`${group}.${value}`), theirs.get(`${windowGroup}.${value}`)]
        if (!here) failures.push(`"${group}.${value}" is written by the application and has no name in ${language}.json`)
        else if (!same(here, there)) failures.push(`"${group}.${value}" is "${here}" in ${language}.json and "${there}" in the window (${windowGroup})`)
      }
    }
  }
  names = `${routes.length} routes, ${kinds.length} kinds of secret and ${recordKinds.length} kinds of audit record named as in the window`
}

if (failures.length > 0) {
  for (const line of failures) console.error(`FAIL: ${line}`)
  process.exit(1)
}
console.log(`i18n OK: ${en.size} keys in both catalogues, the same placeholders, every key used and every used key present; ${names}`)
