// Reads the English texts an agent launch's preparation sends (the launch warnings and the refusals of Codex's keyring
// login and guard hooks) from the Rust sources, fills in their variable parts, and checks that the page knows each one
// (src/launch-texts.ts) and has its catalogue entry. The same for the doubts about the cluster of a held command
// (src/cluster-doubts.ts). A backend text changed without the page would otherwise fall back
// to English unnoticed. Needs a Node that runs TypeScript files (Node 22.18 or later).
import { readFileSync } from 'node:fs'
import { refusalKey, warningKey } from '../src/launch-texts.ts'
import { doubtKey } from '../src/cluster-doubts.ts'

const crates = new URL('../../crates/', import.meta.url)
// A Windows checkout has CRLF line ends; Rust joins a `\` continuation across them, so the copy read here does too.
const read = (path) => readFileSync(new URL(path, crates), 'utf8').replace(/\r\n/g, '\n')
const catalogue = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'))

/** The Rust string literal that starts at `at` (a `"`), unescaped, with `\` line continuations joined. */
function literal(source, at) {
  let out = ''
  for (let i = at + 1; i < source.length; i++) {
    const c = source[i]
    if (c === '"') return out
    if (c !== '\\') {
      out += c
      continue
    }
    const n = source[++i]
    if (n === '\n') {
      while (/\s/.test(source[i + 1])) i++
    } else out += { n: '\n', t: '\t', '"': '"', '\\': '\\', "'": "'" }[n] ?? n
  }
  throw new Error(`an unterminated string at ${at}`)
}

/** A format string with its arguments filled in by sample values (paths, names, reasons). */
function filled(format, rest = '') {
  return format
    .replace(/\{\{/g, '\u0001')
    .replace(/\}\}/g, '\u0002')
    .replace(/\{([A-Za-z_]*)(?::[^}]*)?\}/g, (_, name) => SAMPLE[name] ?? (rest || '/home/fake-user/projects/demo site/file.json'))
    .replace(/\u0001/g, '{')
    .replace(/\u0002/g, '}')
}
const SAMPLE = { name: 'partnerit', MCP_SERVER_NAME: 'partnerit', why: 'Permission denied (os error 13)', action: 'plugin.use', resource: 'mcp:demo', e: 'no display: the display server is not running' }

let failed = 0
const fail = (message) => {
  failed++
  console.error(`FAIL: ${message}`)
}
const known = (group, key) => key !== null && typeof catalogue.agent?.[group]?.[key] === 'string'

// The warnings: every `warnings.push(` of the CLIs' preparation, and the display's warning.
let warnings = 0
for (const file of ['agents/src/lib.rs', 'agents/src/codex.rs', 'agents/src/opencode.rs', 'agents/src/pi.rs']) {
  const source = read(file)
  for (const m of source.matchAll(/warnings\.push\(\s*(?:format!\(\s*)?"/g)) {
    const text = filled(literal(source, m.index + m[0].length - 1))
    warnings++
    const key = warningKey(text)
    if (!known('warning', key)) fail(`${file}: the page does not know the warning "${text}" (key ${key})`)
  }
}
{
  const source = read('services/src/display.rs')
  const m = /GraphicalEnv::Unavailable\(e\) => Some\(format!\("/.exec(source)
  if (!m) fail('services/src/display.rs: the display warning was not found')
  else {
    const text = filled(literal(source, m.index + m[0].length - 1))
    warnings++
    if (!known('warning', warningKey(text))) fail(`display.rs: the page does not know the warning "${text}"`)
  }
}
if (warnings < 20) fail(`only ${warnings} warnings were read from the Rust sources`)

// The refusals of Codex's preparation (crates/agents/src/codex.rs).
const codex = read('agents/src/codex.rs')
const refusals = []
{
  const m = /pub const KEYRING_REFUSAL: &str = "/.exec(codex)
  if (m) refusals.push(['codexKeyring', literal(codex, m.index + m[0].length - 1)])
  const check = codex.indexOf('"the launch was refused because PartnerIT could not check')
  if (check >= 0) refusals.push(['codexHookCheck', filled(literal(codex, check), 'codex was not found')])
  const hooks = codex.indexOf('"Codex would not run the application\'s guard hooks')
  if (hooks >= 0) {
    const format = literal(codex, hooks)
    let n = 0
    const fill = (notes) => format.replace(/\{\}/g, () => (n++ % 2 === 0 ? 'session_start: untrusted, stop: modified' : notes))
    refusals.push(['codexHooks', fill('')], ['codexHooks', fill(' Codex said: a fake note')])
  }
}
if (refusals.length < 4) fail(`only ${refusals.length} refusals were read from codex.rs`)
for (const [want, text] of refusals) {
  const key = refusalKey(text)
  if (key !== want || !known('refusal', key)) fail(`codex.rs: the refusal "${text.slice(0, 80)}…" is known as ${key}, not ${want}`)
}

// Why the name of the cluster or the account of a held command may be wrong: the `doubt: match` of the clusters and the
// `let doubt = match` of the accounts.
let doubts = 0
for (const [file, start] of [['kb-tools/src/targets.rs', 'doubt: match k.state'], ['kb-tools/src/accounts.rs', 'let doubt = match l.state']]) {
  const source = read(file)
  const at = source.indexOf(start)
  if (at < 0) {
    fail(`${file}: the doubts about a cluster's name were not found`)
    continue
  }
  const block = source.slice(at, source.indexOf('};', at) > 0 && file.includes('accounts') ? source.indexOf('};', at) : source.indexOf('});', at))
  for (const m of block.matchAll(/=> Some\("/g)) {
    const text = literal(block, m.index + m[0].length - 1)
    if (text === 'ok') continue
    doubts++
    const key = doubtKey(text)
    if (key === null || typeof catalogue.approvals?.cluster?.doubt?.[key] !== 'string') fail(`${file}: the page does not know the doubt "${text}" (key ${key})`)
  }
}
if (doubts !== 7) fail(`${doubts} doubts about a cluster's name were read from the Rust sources, not 7`)

if (failed) process.exit(1)
console.log(`launch texts: ${warnings} warnings and ${refusals.length} refusals of the Rust sources, and ${doubts} doubts about a cluster, are known to the page`)
