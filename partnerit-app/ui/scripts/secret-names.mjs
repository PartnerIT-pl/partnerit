// The routes of an incident and the kinds of secret that the application writes, read from the Rust sources. Used by
// the `check:i18n` scripts of the window and of the server, so that a new route or kind without a name fails there.
// It stops when a source no longer looks as expected, instead of checking less without a word.
import { readFileSync } from 'node:fs'

const crates = new URL('../../crates/', import.meta.url)
const read = (path) => readFileSync(new URL(path, crates), 'utf8').replace(/\r\n/g, '\n')

/** At least `least` values that the expression's first group finds in the text. */
function values(where, text, expression, least) {
  const found = [...text.matchAll(expression)].map((m) => m[1])
  if (found.length < least) throw new Error(`${where}: ${found.length} value(s) read, at least ${least} expected; the source has another form now`)
  return found
}

/** The names `Route` (secrets/src/incident.rs) is stored under. */
export function incidentRoutes() {
  const body = /pub enum Route \{\n([\s\S]*?)\n\}/.exec(read('secrets/src/incident.rs'))?.[1] ?? ''
  const variants = [...body.matchAll(/^    (?:#\[serde\(rename = "([^"]+)"\)\]\n    )?([A-Z]\w*),$/gm)]
  if (variants.length < 8) throw new Error(`incident.rs: ${variants.length} route(s) read, at least 8 expected`)
  return variants.map(([, stored, name]) => stored ?? name.replace(/(?!^)([A-Z])/g, '_$1').toLowerCase())
}

/** Every `secret_type` an incident can carry. */
export function secretKinds() {
  const catalog = read('secrets/src/catalog/mod.rs')
  const words = /const KINDS: [^=]*= &\[([\s\S]*?)\];/.exec(catalog)?.[1] ?? ''
  const rules = read('secrets/src/rules.rs')
  return [
    ...new Set([
      ...values('rules.rs', rules, /\b(?:line|block)\(\s*"text\.[^"]+",\s*"([^"]+)"/g, 50),
      ...values('rules.rs', rules, /^\s+kind: "([^"]+)"/gm, 2),
      ...values('catalog/mod.rs, KINDS', words, /\("[^"]+", "([^"]+)"\)/g, 15),
      ...values('catalog/mod.rs, the fallback', catalog, /\.unwrap_or\("([a-z-]+)"\)/g, 1),
      ...values('files.rs', read('secrets/src/files.rs'), /\bcf\("[^"]+", "([^"]+)"\)/g, 10),
      ...values('command.rs', read('secrets/src/command.rs'), /\bCREDENTIAL: &str = "([^"]+)"/g, 1),
      ...values('secret_hooks.rs', read('mcp/src/secret_hooks.rs'), /\bUNCHECKED_KIND: &str = "([^"]+)"/g, 1),
    ]),
  ]
}
