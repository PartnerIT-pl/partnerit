// Reads the English texts an agent launch's preparation sends (the launch warnings, the refusals of Codex's keyring
// login and guard hooks, and those of Grok Build and Antigravity CLI with their reasons) from the Rust sources, fills in their variable parts, and checks that the page knows each one
// (src/launch-texts.ts) and has its catalogue entry. The same for the doubts about the cluster of a held command
// (src/cluster-doubts.ts). A backend text changed without the page would otherwise fall back
// to English unnoticed. Needs a Node that runs TypeScript files (Node 22.18 or later).
import { readFileSync } from 'node:fs'
import { ANTIGRAVITY_KNOWN, antigravityWhyKey, cursorOnly, GROK_KNOWN, grokBringsKey, grokWhyKey, refusalKey, refusalTexts, warningKey, warningParts } from '../src/launch-texts.ts'
import { CLOUD_BASES, CLOUD_SKIPS } from '../src/cloud-notes.ts'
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
const SAMPLE = { name: 'partnerit', cli: 'Copilot CLI', MCP_SERVER_NAME: 'partnerit', why: 'Permission denied (os error 13)', action: 'plugin.use', resource: 'mcp:demo', e: 'no display: the display server is not running', version: '1.7.0-rc1', known: '1.6.3, 1.6.4' }

let failed = 0
const fail = (message) => {
  failed++
  console.error(`FAIL: ${message}`)
}
const known = (group, key) => key !== null && typeof catalogue.agent?.[group]?.[key] === 'string'

// The warnings: every `warnings.push(` of the CLIs' preparation, and the display's warning.
let warnings = 0
for (const file of ['agents/src/lib.rs', 'agents/src/codex.rs', 'agents/src/opencode.rs', 'agents/src/opencode_project.rs', 'agents/src/pi.rs', 'agents/src/grok.rs', 'agents/src/antigravity.rs']) {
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
if (warnings < 42) fail(`only ${warnings} warnings were read from the Rust sources`)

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
// The servers that Codex may refuse the whole configuration for: a warning, and the cause after a refusal.
{
  const at = codex.indexOf('"the MCP server {name} has a url')
  const cause = at >= 0 ? filled(literal(codex, at)) : ''
  if (!cause || !read('agents/src/lib.rs').includes('{e} The cause may be this: {}') || !known('warning', warningKey(cause))) fail(`codex.rs: the page does not know the warning "${cause}"`)
  for (const [, text] of refusals.slice(1)) {
    const shown = refusalTexts((key) => key, `${text} The cause may be this: ${cause}; ${cause}`)
    const parts = shown?.fix.filter((p) => p.text.includes('codexServerBoth')).length
    if (parts !== 2) fail(`codex.rs: the cause after a refusal is shown ${parts} times, not twice`)
  }
}
for (const [want, text] of refusals) {
  const key = refusalKey(text)
  if (key !== want || !known('refusal', key)) fail(`codex.rs: the refusal "${text.slice(0, 80)}…" is known as ${key}, not ${want}`)
}

// What a project makes PartnerIT refuse for Codex CLI, Copilot CLI and OpenCode: each with its own texts, which name the server, the reason
// and the file.
const named = (key, values = {}) => {
  const text = key.split('.').reduce((o, k) => o?.[k], catalogue)
  if (typeof text !== 'string') {
    fail(`the catalogue has no ${key}`)
    return key
  }
  return text.replace(/\{(\w+)\}/g, (_, name) => (name in values ? values[name] : fail(`${key}: no value for {${name}}`)))
}
const words = (parts) => parts.map((p) => p.text).join('')
{
  const FILE = '/home/fake-user/projects/demo, two (old)/config'
  for (const [file, start, want, says] of [
    ['agents/src/codex.rs', "the project's {} defines an MCP server named {name}", 'codexMcpTaken', ['partnerit', FILE]],
    ['agents/src/lib.rs', 'the project defines an MCP server named {name}, like PartnerIT\'s own, and Copilot CLI', 'copilotMcpTaken', ['partnerit', '.mcp.json', '.github/mcp.json', '.copilot/mcp-config.json']],
    ['agents/src/lib.rs', 'the project defines an MCP server named {MCP_SERVER_NAME}, which is the name', 'mcpTaken', ['partnerit', '.mcp.json']],
    ['agents/src/lib.rs', "the project's MCP configuration could not be read ({})", 'projectMcpUnread', [FILE]],
    ['agents/src/opencode_project.rs', "the project's OpenCode configuration file {} could not be read", 'opencodeProjectUnread', [SAMPLE.why, FILE]],
    ['agents/src/opencode_project.rs', "the project's OpenCode configuration is too large", 'opencodeProjectTooLarge', ['.opencode']],
  ]) {
    const source = read(file)
    const at = source.indexOf(`"${start}`)
    if (at < 0) {
      fail(`${file}: the refusal ${want} was not found`)
      continue
    }
    const text = filled(literal(source, at), FILE)
    refusals.push([want, text])
    const key = refusalKey(text)
    const shown = key === want && refusalTexts(named, text)
    if (!shown) fail(`${file}: the refusal "${text}" is known as ${key}, not ${want}`)
    else for (const v of says) if (!`${shown.text} ${words(shown.fix)}`.includes(v)) fail(`${file}: the refusal ${want} does not say ${v}: ${shown.text} ${words(shown.fix)}`)
  }
}

// OpenCode: a list of files with credentials that the backend cut off shows how many more there are, in every language.
{
  const source = read('agents/src/opencode_project.rs')
  const suffix = /format!\("(; \{more\} more like these)"\)/.exec(source)?.[1]
  const at = source.indexOf('"this launch leaves out {files}{more} of the project, because files with credentials')
  if (!suffix || at < 0) fail('opencode_project.rs: the warning about files with credentials was not found')
  else {
    const files = ['/srv/fake/certs/a.key', '/srv/fake/certs/b.key']
    const text = (more) => literal(source, at).replace('{files}', files.join(', ')).replace('{more}', more)
    for (const language of ['en', 'pl']) {
      const entries = JSON.parse(readFileSync(new URL(`../src/locales/${language}.json`, import.meta.url), 'utf8'))
      const say = (key, values = {}) => (key.split('.').reduce((o, k) => o?.[k], entries) ?? fail(`${language}: no ${key}`) ?? key).replace(/\{(\w+)\}/g, (_, name) => values[name] ?? fail(`${language} ${key}: no value for {${name}}`))
      for (const [more, shown] of [['', false], [suffix.replace('{more}', '15'), true]]) {
        const parts = warningParts(say, text(more))
        if (parts.filter((p) => p.code && files.includes(p.text)).length !== 2 || words(parts).includes('15') !== shown) fail(`${language}: the warning about files with credentials is not right with "${more}": ${words(parts)}`)
      }
    }
  }
}

// Grok Build (crates/agents/src/grok.rs): the refusals of `check_inspection`, every reason why it could not be asked
// about itself, what a project brings that makes it ask about the folder, and the detail of a CLI that is missing while
// the older Cursor CLI is there. The texts are also put together with the English catalogue, so a missing entry or a
// value left out shows.
const literals = (text, re) => [...text.matchAll(re)].map((m) => literal(text, m.index + m[0].length - 1))
const REFUSAL = /\bErr\((?:format!\(\s*)?"/g
let groks = 0
{
  const source = read('agents/src/grok.rs').split('#[cfg(test)]')[0]
  const FILE = '/home/fake-user/projects/demo, two (old)/config.toml'
  const version = /pub const MIN_VERSION: \(u32, u32, u32\) = \((\d+), (\d+), (\d+)\)/.exec(source)?.slice(1).join('.')
  if (version !== GROK_KNOWN) fail(`grok.rs checks against grok ${version}, the page names ${GROK_KNOWN}`)

  const inspection = source.slice(source.indexOf('pub fn check_inspection'), source.indexOf('/// What the project under `root` brings'))
  const wrapper = source.indexOf('"the launch was refused because PartnerIT could not check')
  if (!inspection || wrapper < 0) fail('grok.rs: the refusals were not found')
  const refused = literals(inspection, REFUSAL).map((t) => filled(t, t.includes('hooks ({})') ? 'PreToolUse, Stop' : FILE))
  if (refused.length !== 4 || (inspection.match(/\bErr\(/g) ?? []).length !== 4) fail(`${refused.length} refusals of check_inspection were read from grok.rs, not 4`)
  for (const text of refused) {
    groks++
    const key = refusalKey(text)
    if (!key?.startsWith('grok')) fail(`grok.rs: the page does not know the refusal "${text}" (key ${key})`)
    else {
      const said = refusalTexts(named, text)
      if (text.startsWith('a policy') || text.includes('defines an MCP server') ? !words(said.fix).includes(FILE) : false) fail(`grok.rs: the refusal ${key} does not name the file`)
    }
  }
  const rest = source.slice(0, source.indexOf('pub fn check_inspection')) + source.slice(source.indexOf('/// What the project under `root` brings'))
  const whys = [...literals(rest, REFUSAL), ...literals(rest, /\bunchecked\((?:format!\(\s*)?"/g)]
  if (whys.length !== 5) fail(`${whys.length} reasons of a failed check were read from grok.rs, not 5`)
  for (const why of whys) {
    groks++
    const reason = why.replace('{x}.{y}.{z}', '1.9.3').replace('{a}.{b}.{c}', version).replace('{}', why.startsWith('the working') ? '/srv/gone' : 'inspect').replace('{e}', 'no answer in 10 s')
    const text = literal(source, wrapper).replace('{why}', reason).replace('{}.{}.{}', version)
    const key = grokWhyKey(text)
    if (refusalKey(text) !== 'grokCheck' || key === null) fail(`grok.rs: the page does not know the reason "${reason}" (${refusalKey(text)}, ${key})`)
    else {
      const said = refusalTexts(named, text)
      if (key === 'version' && !(said.text.includes('1.9.3') && said.text.includes(version))) fail(`the refusal of an old grok names no versions: ${said.text}`)
    }
  }

  const known = Object.fromEntries([...source.matchAll(/^(?:pub\(crate\) )?const (HOOKS|SERVERS|VARIABLES|RULES|UNREADABLE|OTHER|MORE): &str = "/gm)].map((m) => [m[1], literal(source, m.index + m[0].length - 1)]))
  const used = new Set([...source.matchAll(/(?:\bv\.push\(|vec!\[)([A-Z_]+)[)\]]/g)].map((m) => m[1]))
  for (const name of used) if (!known[name]) fail(`grok.rs: what a project brings has a kind ${name} this check does not read`)
  const reasons = [
    ...Object.values(known).map((w) => `${w} (${FILE})`),
    ...literals(source, /found\.push\(format!\("/g).map((t) => t.replace(/\{([A-Z]+)\}/, (_, name) => known[name]).replace('{}', FILE)),
    ...literals(source, /brings\.insert\(0, "/g),
  ]
  if (reasons.length < 9) fail(`only ${reasons.length} reasons for the question about the folder were read from grok.rs`)
  for (const reason of reasons) {
    groks++
    const got = grokBringsKey(reason)
    if (!got || typeof catalogue.agent.grokBrings?.[got.key] !== 'string' || (got.path !== null && got.path !== FILE)) fail(`grok.rs: the page does not know the reason "${reason}" (${JSON.stringify(got)})`)
  }
  const trust = literals(source, /warnings\.push\(format!\(\s*"/g).find((t) => t.startsWith('the project brings'))
  const parts = warningParts(named, (trust ?? '').replace('{}', reasons.join(', ')))
  if (parts.filter((p) => p.code && p.text === FILE).length !== reasons.filter((r) => r.includes(FILE)).length) fail(`the warning about the folder does not show each file: ${words(parts)}`)

  const state = read('agents/src/cli_state.rs')
  const older = /pub const CURSOR_AGENT_ONLY: &str = "/.exec(state)
  const found = older && cursorOnly(literal(state, older.index + older[0].length - 1))
  if (found?.command !== 'cursor-agent update --channel grok' || found.old !== 'cursor-agent') fail('cli_state.rs: the page does not know the detail CURSOR_AGENT_ONLY')
}

// Antigravity CLI (crates/agents/src/antigravity.rs): every refusal, each with an entry of its own, every reason why it could
// not be asked about itself, and the warnings that name files, each file shown as code.
let antigravity = 0
{
  const source = read('agents/src/antigravity.rs').split('#[cfg(test)]')[0]
  const FILES = ['/home/fake-user/projects/demo, two (old)/hooks.json', '/home/fake-user/.gemini/config/hooks.json']
  const tested = /pub const TESTED_VERSIONS: &\[\(u32, u32, u32\)\] = &\[(.*)\];/.exec(source)?.[1]
  const versions = [...(tested ?? '').matchAll(/\((\d+), (\d+), (\d+)\)/g)].map((m) => m.slice(1).join('.'))
  if (versions[0] !== ANTIGRAVITY_KNOWN) fail(`antigravity.rs needs ${versions[0]} or newer, the page names ${ANTIGRAVITY_KNOWN}`)

  // The two answers about the version are reasons of the check, the others refusals. `{whose}` stands for one of two places.
  const said = literals(source, REFUSAL)
  const isWhy = (t) => t.startsWith('this is Antigravity CLI') || t.startsWith('`agy')
  const places = literals(source, /\((?:person|project), "/g)
  const refused = said.filter((t) => !isWhy(t)).flatMap((t) => (t.startsWith('{whose}') ? places.map((w) => t.replace('{whose}', w)) : [t]))
  if (said.length !== 12 || places.length !== 2) fail(`${said.length} refusals and ${places.length} places of an MCP server were read from antigravity.rs, not 12 and 2`)
  const keys = new Set()
  for (const format of refused) {
    antigravity++
    const text = filled(format, FILES[0])
    const key = refusalKey(text)
    if (!key?.startsWith('antigravity')) {
      fail(`antigravity.rs: the page does not know the refusal "${text}" (key ${key})`)
      continue
    }
    const shown = refusalTexts(named, text)
    const all = `${shown.text} ${words(shown.fix)}`
    if (text.includes(FILES[0]) && !shown.fix.some((p) => p.code && p.text === FILES[0])) fail(`antigravity.rs: the refusal ${key} does not name the file: ${all}`)
    keys.add(all)
  }
  if (keys.size !== refused.length) fail(`antigravity.rs: ${refused.length} refusals have ${keys.size} different texts in the page`)

  const wrapper = source.indexOf('"the launch was refused because PartnerIT could not check')
  if (wrapper < 0) fail('antigravity.rs: the refusal of a check that failed was not found')
  const whys = [...said.filter(isWhy), ...literals(source, /\bunchecked\((?:format!\(\s*)?"/g)]
  if (whys.length !== 5) fail(`${whys.length} reasons of a failed check were read from antigravity.rs, not 5`)
  for (const why of whys) {
    antigravity++
    const reason = why.replace('{x}.{y}.{z}', '1.5.30').replace('{a}.{b}.{c}', versions[0]).replace('{}', '/srv/gone').replace(/\{(?:what|command)\}/, '/hooks').replace('{e}', 'no answer in 10 s')
    const text = literal(source, wrapper).replace('{why}', reason).replace('{a}.{b}.{c}', versions[0])
    const key = antigravityWhyKey(text)
    if (refusalKey(text) !== 'antigravityCheck' || key === null) fail(`antigravity.rs: the page does not know the reason "${reason}" (${refusalKey(text)}, ${key})`)
    else {
      const shown = refusalTexts(named, text)
      const values = { version: ['1.5.30', versions[0]], directory: ['/srv/gone'], notRun: ['agy /hooks', 'no answer in 10 s'], noList: ['agy /hooks'], noVersion: ['agy --version'] }[key]
      for (const v of values) if (!shown.text.includes(v)) fail(`the refusal for the reason ${key} does not say ${v}: ${shown.text}`)
    }
  }

  const listed = literals(source, /warnings\.push\(format!\(\s*"/g).filter((t) => /\(\{\}\)|\(\{files\}\)|could not read \{\}/.test(t))
  if (listed.length !== 5) fail(`${listed.length} warnings with a list of files were read from antigravity.rs, not 5`)
  for (const format of listed) {
    antigravity++
    const parts = warningParts(named, format.replace(/\{(?:files)?\}/, FILES.join(', ')))
    if (parts.filter((p) => p.code && FILES.includes(p.text)).length !== 2) fail(`antigravity.rs: a warning does not show each file: ${words(parts)}`)
  }
}

// Why the name of the cluster or the account of a held command may be wrong: the codes of `ClusterDoubt`, each with a text for a
// cluster and one for an account, and its English sentence, which an older core sends in the code's place.
let doubts = 0
{
  const source = read('gate/src/report.rs')
  const list = source.match(/pub enum ClusterDoubt \{([\s\S]*?)\n\}/)?.[1] ?? ''
  const text = (key) => key !== null && typeof catalogue.approvals?.cluster?.doubt?.[key] === 'string'
  for (const [, name] of list.matchAll(/^ {4}([A-Z][a-z]+),$/gm)) {
    doubts++
    for (const account of [false, true]) {
      const key = doubtKey(name.toLowerCase(), account)
      if (!text(key) || (name !== 'Ambiguous' && key.startsWith('ambiguous'))) fail(`gate/src/report.rs: the page has no text for the doubt ${name} (key ${key})`)
    }
  }
  const sentences = source.slice(source.indexOf('impl ClusterDoubt'), source.indexOf('pub enum Note'))
  for (const m of sentences.matchAll(/ClusterDoubt::([A-Z][a-z]+), (_|true|false)\) => "/g)) {
    const sentence = literal(sentences, m.index + m[0].length - 1)
    const account = m[2] === 'true'
    if (doubtKey(sentence, account) !== doubtKey(m[1].toLowerCase(), account)) fail(`gate/src/report.rs: the page does not know the sentence "${sentence}" of an older core`)
  }
  if (!text(doubtKey('a_newer_code', false))) fail('cluster-doubts.ts: a code of a newer core has no text')
}
// The codes of a held cluster or cloud command's notes, in both directions.
for (const [type, known, group] of [['CloudSkip', CLOUD_SKIPS, 'cloud_skip'], ['CloudBasis', CLOUD_BASES, 'cloud_basis']]) {
  const list = read('gate/src/report.rs').match(new RegExp(`pub enum ${type} \\{([\\s\\S]*?)\\n\\}`))?.[1] ?? ''
  const names = [...list.matchAll(/^ {4}([A-Z][A-Za-z]+),$/gm)].map((m) => m[1].replace(/(?!^)[A-Z]/g, '_$&').toLowerCase())
  if (!names.length || names.length !== known.size) fail(`gate/src/report.rs: ${type} has ${names.length} codes, the page knows ${known.size}`)
  for (const n of names) if (!known.has(n) || typeof catalogue.approvals?.note?.[group]?.[n] !== 'string') fail(`gate/src/report.rs: the page has no text for the ${type} "${n}"`)
}
if (doubts !== 4) fail(`${doubts} doubts about a cluster's name were read from the Rust sources, not 4`)

if (failed) process.exit(1)
console.log(`launch texts: ${warnings} warnings and ${refusals.length} refusals of the Rust sources, ${groks} refusals and reasons of Grok Build, ${antigravity} of Antigravity CLI, and ${doubts} doubts about a cluster, are known to the page`)
