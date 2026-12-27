// The kinds of audit record that the application writes, read from the Rust sources. Used by `check:i18n` of the window
// and of the server (like `secret-names.mjs`), so that a kind written without a name, and a refusal or a failure
// written without an outcome, fails there. It stops when a source no longer looks as expected, instead of checking less
// without a word.
//
// How the kinds are found (no list of kinds is kept by hand):
//  1. The typed events: the variants of `enum Event` in `crates/audit/src/model.rs` (`ToolCallStarted` is
//     `tool_call_started`; a `#[serde(rename = "...")]` is honoured).
//  2. The kinds of `Event::Unknown { kind: ... }`, which is what every crate writes its own kinds with: a literal, or a
//     constant that is resolved to its value (`const NAME: &str = "..."` anywhere in the sources).
//  3. The writer functions. A function with a `&str` parameter that reaches the `kind` of an `Event::Unknown` (directly,
//     or by passing it on to another writer function: `record`, `record_with`, `custom`, `launch_ssh`, ...) is a writer
//     function, found by repeating this until nothing new is found. Every call of one gives its kind at the place of
//     that parameter: a literal, or a constant.
//
// Kinds assembled at run time. A call whose kind is not a literal or a constant (a `format!`, a variable that holds
// the result of a `match`, a field) cannot be read from the text. Such a call must be named in `ASSEMBLED` below, with
// the kinds it can write and the reason; the script reports a call that is neither resolved nor listed, so an
// assembled kind cannot slip in unnoticed, and it reports an entry of `ASSEMBLED` that no call matches any more. The
// kinds of an entry are still checked for a name and an outcome, so the table is a list of places, not an exemption.
//
// Not covered: a record written by something that is not Rust (there is none: the page does not write records), and a
// kind assembled in a way the table does not name, which the unresolved-call report catches.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

// fileURLToPath, not URL.pathname: on Windows the pathname is /C:/..., which node reads as C:\C:\... (job-hfs.10). With
// forward slashes, which Windows takes too: the tables below name their files that way.
const appRoot = fileURLToPath(new URL('../../', import.meta.url)).split(sep).join('/')
const CORE = 'partnerit-core/'
/** The core's own program writes records too (the links of windows). */
const coreRoot = fileURLToPath(new URL('../../../partnerit-core/', import.meta.url)).split(sep).join('/')

// The Rust files whose code can write a record: the `src` directory of every crate, of `src-tauri` and of `partnerit-core`,
// tests left out.
function sourceFiles() {
  const out = []
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name)
      if (statSync(path).isDirectory()) walk(path)
      else if (name.endsWith('.rs')) out.push(path.split(sep).join('/'))
    }
  }
  for (const crate of readdirSync(join(appRoot, 'crates'))) {
    const src = join(appRoot, 'crates', crate, 'src')
    if (statSync(join(appRoot, 'crates', crate)).isDirectory() && readdirSyncSafe(src)) walk(src)
  }
  walk(join(appRoot, 'src-tauri', 'src'))
  walk(join(coreRoot, 'src'))
  return out.sort()
}

function readdirSyncSafe(dir) {
  try {
    return statSync(dir).isDirectory()
  } catch {
    return false
  }
}

/** Source text without the test module (it starts at the first `#[cfg(test)]`), whole-line comments and char literals. */
function code(path) {
  let text = readFileSync(path, 'utf8').replace(/\r\n/g, '\n')
  const cut = text.search(/^#\[cfg\(test\)\]/m)
  if (cut >= 0) text = text.slice(0, cut)
  return text
    .split('\n')
    .map((line) => (/^\s*\/\//.test(line) ? '' : line))
    .join('\n')
    .replace(/'(?:\\.|[^'\\])'/g, "'x'")
}

/** The index after the string literal that starts at `i` (a plain or a raw string). */
function skipString(text, i) {
  const raw = /^r(#*)"/.exec(text.slice(i, i + 12))
  if (raw) {
    const end = text.indexOf(`"${raw[1]}`, i + raw[0].length)
    return end < 0 ? text.length : end + 1 + raw[1].length
  }
  for (let j = i + 1; j < text.length; j++) {
    if (text[j] === '\\') j++
    else if (text[j] === '"') return j + 1
  }
  return text.length
}

/** The index of the bracket that closes the one at `open`, strings skipped. */
function matching(text, open) {
  const pairs = { '(': ')', '[': ']', '{': '}' }
  const stack = []
  for (let i = open; i < text.length; i++) {
    const c = text[i]
    if (c === '"' || (c === 'r' && /^r#*"/.test(text.slice(i, i + 12)) && !/\w/.test(text[i - 1] ?? ' '))) {
      i = skipString(text, i) - 1
    } else if (pairs[c]) stack.push(pairs[c])
    else if (c === ')' || c === ']' || c === '}') {
      stack.pop()
      if (stack.length === 0) return i
    }
  }
  return -1
}

/** The text split at the commas that are not inside a bracket or a string. */
function splitTop(text) {
  const parts = []
  let depth = 0
  let from = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '"' || (c === 'r' && /^r#*"/.test(text.slice(i, i + 12)) && !/\w/.test(text[i - 1] ?? ' '))) i = skipString(text, i) - 1
    else if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') depth--
    else if (c === '<' && /[A-Za-z]/.test(text[i + 1] ?? '') && /\w/.test(text[i - 1] ?? ' ')) depth++
    else if (c === '>' && depth > 0 && text[i - 1] !== '-' && text[i - 1] !== '=') depth--
    else if (c === ',' && depth === 0) {
      parts.push(text.slice(from, i))
      from = i + 1
    }
  }
  parts.push(text.slice(from))
  return parts.map((p) => p.trim()).filter((p) => p.length > 0)
}

// A kind: lower-case words joined by `_`. `LOCAL` is stricter (two words at least) for the text of a variable's initialiser.
const KIND = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/
const LOCAL = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/
const line = (text, index) => text.slice(0, index).split('\n').length

/** `const NAME: &str = "value";` anywhere: name -> values, those of the same program (the application, `partnerit-core`) when it has any. */
function constants(files) {
  const map = new Map()
  for (const f of files) {
    for (const m of f.text.matchAll(/\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*&(?:'static\s+)?str\s*=\s*"([^"]*)"/g)) {
      map.set(m[1], [...(map.get(m[1]) ?? []), { value: m[2], core: f.path.startsWith(CORE) }])
    }
  }
  return (file) => ({
    has: (name) => map.has(name),
    get: (name) => {
      const all = map.get(name)
      const near = all?.filter((c) => c.core === file.startsWith(CORE))
      return (near?.length ? near : all)?.map((c) => c.value)
    },
  })
}

/** Every `fn`: its name, parameters (names, and whether it has `self`) and body, with the position in the file. */
function functions(file) {
  const out = []
  for (const m of file.text.matchAll(/\bfn\s+([a-z_][a-z0-9_]*)\s*(?:<[^(]*?>)?\s*\(/g)) {
    const open = m.index + m[0].length - 1
    const close = matching(file.text, open)
    if (close < 0) continue
    const params = splitTop(file.text.slice(open + 1, close))
    let k = close + 1
    while (k < file.text.length && file.text[k] !== '{' && file.text[k] !== ';') k++
    if (file.text[k] !== '{') continue
    const end = matching(file.text, k)
    const hasSelf = params.length > 0 && /\bself\b/.test(params[0]) && !params[0].includes(':')
    const names = params.filter((_, i) => !(hasSelf && i === 0)).map((p) => /^(?:mut\s+)?(\w+)\s*:/.exec(p)?.[1] ?? null)
    const types = params.filter((_, i) => !(hasSelf && i === 0)).map((p) => p.replace(/^[^:]*:/, '').trim())
    const isPublic = /\bpub(?:\([^)]*\))?\s+(?:(?:async|const|unsafe)\s+)*$/.test(file.text.slice(Math.max(0, m.index - 40), m.index))
    out.push({ name: m[1], isPublic, hasSelf, names, types, body: file.text.slice(k, end + 1), start: m.index, end, at: line(file.text, m.index), file: file.path })
  }
  return out
}

/** The calls of `name(...)` (a function or a method, not a definition): their arguments and where they are. */
function calls(file, name) {
  const out = []
  const re = new RegExp(`(?<![\\w])${name}\\s*\\(`, 'g')
  for (const m of file.text.matchAll(re)) {
    if (/\bfn\s+$/.test(file.text.slice(Math.max(0, m.index - 6), m.index))) continue
    const open = m.index + m[0].length - 1
    const close = matching(file.text, open)
    if (close < 0) continue
    out.push({ args: splitTop(file.text.slice(open + 1, close)), at: line(file.text, m.index), index: m.index, file: file.path })
  }
  return out
}

/** The values of one argument: a literal, or a constant that is resolved. `null` when it can be neither. */
function valueOf(arg, consts) {
  const lit = /^&?\s*"([^"]*)"(?:\.(?:into|to_string|to_owned)\(\))?$/.exec(arg)
  if (lit) return [lit[1]]
  const name = /^&?\s*(?:[\w:]*::)?([A-Z][A-Z0-9_]*)(?:\.(?:into|to_string|to_owned)\(\))?$/.exec(arg)
  if (name && consts.has(name[1])) return consts.get(name[1])
  return null
}

/**
 * Calls whose kind is assembled at run time, by the file's path (relative to `partnerit-app/`, or from `partnerit-core/`), the function
 * that makes the call and the reason, with the kinds the call can write. See the head of this file.
 */
export const ASSEMBLED = [
  // `crates/desktop-tools/src/gate.rs`: `blocked_kind()` is `format!("{}_input_blocked", self.transport.prefix())`, the
  // refusal of an agent's input to a desktop or web session; `Transport::prefix` (ctx.rs) gives the prefixes.
  {
    file: 'crates/desktop-tools/src/gate.rs',
    function: 'refuse_secret',
    callee: 'record_with',
    reason: '`<transport prefix>_input_blocked`',
    kinds: () => transportPrefixes().map((p) => `${p}_input_blocked`),
  },
  {
    file: 'crates/desktop-tools/src/gate.rs',
    function: 'refuse_without_gate',
    callee: 'record_with',
    reason: '`<transport prefix>_input_blocked`',
    kinds: () => transportPrefixes().map((p) => `${p}_input_blocked`),
  },
  // `partnerit-core/src/lib.rs`: the kind is the `event` of a change in the journal of window keys (key_changes.rs).
  { file: 'partnerit-core/src/lib.rs', function: 'audit', reason: 'the `event` of a `KeyChange`', kinds: () => keyChangeKinds() },
  // `crates/services/src/issues.rs`: one function writes every record of the issue panel, the kind is a field of the note.
  { file: 'crates/services/src/issues.rs', function: 'append', reason: 'the `kind` of a `Note`', kinds: () => issueKinds() },
  // `crates/services/src/workspaces.rs`: one function writes the record of every change of workspaces.
  { file: 'crates/services/src/workspaces.rs', function: 'append', reason: 'the `kind` of a `Record`', kinds: () => workspaceKinds() },
  // `crates/services/src/registry.rs`: the local commands give their records to one closure, the kind is its first argument.
  { file: 'crates/services/src/registry.rs', function: 'noted', callee: 'record_change', reason: 'the first argument of a `Note`', kinds: () => registryNoteKinds() },
  // `partnerit-core/src/install_info.rs`: the record of a window's update (job-q59c); `check()` chooses the kind from the
  // record's `event`.
  { file: 'partnerit-core/src/install_info.rs', function: 'record', callee: 'record_app_update', reason: 'the kind `check()` chooses from the `event`', kinds: () => appUpdateKinds() },
]

/** The kinds `check()` of partnerit-core/src/install_info.rs maps an update's `event` to: its `=> APP_UPDATE_*` arms,
 *  resolved in crates/services/src/services.rs. */
function appUpdateKinds() {
  const names = [...readFileSync(join(coreRoot, 'src/install_info.rs'), 'utf8').matchAll(/=> (APP_UPDATE_[A-Z_]+),/g)].map((m) => m[1])
  const services = readFileSync(join(appRoot, 'crates/services/src/services.rs'), 'utf8')
  const found = names.map((n) => services.match(new RegExp(`pub const ${n}: &str = "([a-z_]+)"`))?.[1]).filter(Boolean)
  if (found.length < 2 || found.length !== names.length) throw new Error(`install_info.rs: ${found.length} of ${names.length} update kind(s) resolved, at least 2 expected`)
  return found
}

/** The events of the journal of window keys: the `window_key_*` constants of partnerit-core/src/key_changes.rs. */
function keyChangeKinds() {
  const found = [...readFileSync(join(coreRoot, 'src/key_changes.rs'), 'utf8').matchAll(/pub const (?!FILE\b)[A-Z]+: &str = "(window_key_[a-z_]+)"/g)].map((m) => m[1])
  if (found.length < 2) throw new Error(`key_changes.rs: ${found.length} event(s) read, at least 2 expected`)
  return found
}

/** The records of the issue panel: the `issue_*` constants of crates/services/src/issues.rs. */
function issueKinds() {
  const found = [...readFileSync(join(appRoot, 'crates/services/src/issues.rs'), 'utf8').matchAll(/pub const [A-Z_]+: &str = "(issue_[a-z_]+)"/g)].map((m) => m[1])
  if (found.length < 5) throw new Error(`issues.rs: ${found.length} record kind(s) read, at least 5 expected`)
  return found
}

/** The records about workspaces: the constants of crates/services/src/workspaces.rs. */
function workspaceKinds() {
  const found = [...readFileSync(join(appRoot, 'crates/services/src/workspaces.rs'), 'utf8').matchAll(/pub const [A-Z_]+: &str = "([a-z_]*workspace[a-z_]*)"/g)].map((m) => m[1])
  if (found.length < 6) throw new Error(`workspaces.rs: ${found.length} record kind(s) read, at least 6 expected`)
  return found
}

/** The kinds of the `note(<CONSTANT>, ..)` calls of crates/services/src/registry.rs, resolved where the constants are. */
function registryNoteKinds() {
  const source = (file) => readFileSync(join(appRoot, file), 'utf8')
  const names = [...new Set([...source('crates/services/src/registry.rs').split('#[cfg(test)]')[0].matchAll(/\bnote\((?:\w+::)*([A-Z_]+),/g)].map((m) => m[1]))]
  const constants = source('crates/services/src/registry_person.rs') + source('crates/services/src/server_deleted.rs') + source('crates/kb-tools/src/person.rs')
  const found = names.map((n) => constants.match(new RegExp(`pub const ${n}: &str = "([a-z_]+)"`))?.[1]).filter(Boolean)
  if (found.length < 4 || found.length !== names.length) throw new Error(`registry.rs: ${found.length} of ${names.length} record kind(s) resolved, at least 4 expected`)
  return found
}

/** The prefixes of `Transport::prefix` (desktop-tools/src/ctx.rs): `rdp`, `vnc`, `display`, `web`. */
function transportPrefixes() {
  const text = readFileSync(join(appRoot, 'crates/desktop-tools/src/ctx.rs'), 'utf8')
  const start = text.indexOf('pub fn prefix(self)')
  const body = text.slice(start, matching(text, text.indexOf('{', start)))
  const found = [...body.matchAll(/Transport::\w+ => "([a-z]+)"/g)].map((m) => m[1])
  if (found.length < 4) throw new Error(`ctx.rs: ${found.length} transport prefix(es) read, at least 4 expected`)
  return found
}

/** The names of the `Event` variants. */
function eventKinds() {
  const text = readFileSync(join(appRoot, 'crates/audit/src/model.rs'), 'utf8').replace(/\r\n/g, '\n')
  const start = text.indexOf('pub enum Event {')
  if (start < 0) throw new Error('model.rs: `pub enum Event` not found; the source has another form now')
  const body = text.slice(start, matching(text, text.indexOf('{', start)))
  const kinds = []
  let rename = null
  for (const l of body.split('\n')) {
    const r = /^    #\[serde\(rename = "([^"]+)"\)\]/.exec(l)
    if (r) rename = r[1]
    const v = /^    ([A-Z]\w*)\b/.exec(l)
    if (v && !/^    (?:\/\/|#)/.test(l)) {
      if (v[1] !== 'Unknown') kinds.push(rename ?? v[1].replace(/(?!^)([A-Z])/g, '_$1').toLowerCase())
      rename = null
    }
  }
  if (kinds.length < 20) throw new Error(`model.rs: ${kinds.length} event(s) read, at least 20 expected`)
  return kinds
}

/** What the sources write. `{ kinds: Map<kind, where[]>, unresolved: [..], stale: [..] }`. */
export function auditKindSources() {
  const files = sourceFiles().map((path) => ({ path: path.startsWith(coreRoot) ? CORE + path.slice(coreRoot.length) : path.slice(appRoot.length), text: code(path) }))
  const constsOf = constants(files)
  const kinds = new Map()
  const add = (kind, where) => {
    if (!KIND.test(kind)) return
    kinds.set(kind, [...(kinds.get(kind) ?? []), where])
  }
  for (const k of eventKinds()) add(k, 'crates/audit/src/model.rs')

  const fns = files.flatMap((file) => functions(file).map((f) => ({ ...f, file: file.path })))
  const textOf = new Map(files.map((f) => [f.path, f.text]))
  // The writer functions: each definition, with the positions of the parameters that reach a kind (a method's `self` is
  // not counted). A call is matched with the definitions of its name in its own file when there are any (a function
  // defined next to its caller is the one called), else in its own program (`partnerit-core` uses the application's crates,
  // and has functions of the same names), else with all the definitions of that name.
  for (const f of fns) f.sink = new Set()
  const definitionsFor = (file, name) => {
    const named = fns.filter((f) => f.name === name)
    // A function without `pub` is called only in its own file and in the modules below it; a trait's method has no
    // `pub` either, so when nothing else is left every definition counts.
    const visible = named.filter((f) => f.isPublic || f.file === file || file.startsWith(f.file.replace(/(?:\/(?:mod|lib|main))?\.rs$/, '/')))
    const all = visible.length ? visible : named
    const own = all.filter((f) => f.file === file)
    if (own.length) return own
    const near = all.filter((f) => f.file.startsWith(CORE) === file.startsWith(CORE))
    return near.length ? near : all
  }
  /** For a call with `count` arguments: two functions of one name (`record`) are told apart by their number of parameters. */
  const positionsOf = (file, name, count) => {
    const set = new Set()
    const defined = definitionsFor(file, name)
    const fitting = defined.filter((d) => d.names.length === count)
    for (const d of fitting.length ? fitting : defined) d.sink.forEach((p) => set.add(p))
    return set
  }
  const sinkNames = () => new Set(fns.filter((f) => f.sink.size > 0).map((f) => f.name))
  const bareOf = (arg) => arg.replace(/^&/, '').replace(/\.(?:into|to_string)\(\)$/, '')
  for (let again = true; again; ) {
    again = false
    for (const f of fns) {
      f.names.forEach((param, index) => {
        if (!param || f.sink.has(index) || !/&\s*(?:'static\s+)?str|impl\s+Into<String>/.test(f.types[index])) return
        const direct = new RegExp(`Event::Unknown\\s*\\{\\s*kind:\\s*${param}\\b`).test(f.body)
        let passed = false
        for (const name of sinkNames()) {
          for (const c of calls({ text: f.body, path: f.file }, name)) {
            if ([...positionsOf(f.file, name, c.args.length)].some((p) => c.args[p] !== undefined && bareOf(c.args[p]) === param)) passed = true
          }
        }
        if (direct || passed) {
          f.sink.add(index)
          again = true
        }
      })
    }
  }
  const sinks = new Set(sinkNames())
  if (sinks.size < 4) throw new Error(`${sinks.size} writer function(s) found, at least 4 expected; the sources have another form now`)

  const enclosing = (file, index) => fns.find((f) => f.file === file && f.start <= index && index <= f.end)
  /** The literals a local variable can hold where it is used: those of its last `let` before the use, in the function. */
  const localValues = (fn, name, index) => {
    if (!fn) return null
    const consts = constsOf(fn.file)
    const before = fn.body.slice(0, index - (fn.end - fn.body.length + 1))
    const lets = [...before.matchAll(new RegExp(`\\blet\\s+(?:mut\\s+)?${name}\\b[^=;]*=\\s*`, 'g'))]
    const last = lets.at(-1)
    if (!last) return null
    const rest = before.slice(last.index + last[0].length)
    // The initialiser runs to the `;` that ends the statement.
    let depth = 0
    let i = 0
    for (; i < rest.length; i++) {
      const c = rest[i]
      if (c === '"') i = skipString(rest, i) - 1
      else if ('([{'.includes(c)) depth++
      else if (')]}'.includes(c)) depth--
      else if (c === ';' && depth === 0) break
    }
    const initialiser = fn.body.slice(last.index + last[0].length, last.index + last[0].length + i)
    const values = [...initialiser.matchAll(/"([^"]*)"/g)].map((m) => m[1]).filter((v) => LOCAL.test(v))
    for (const m of initialiser.matchAll(/\b([A-Z][A-Z0-9_]*)\b/g)) values.push(...(consts.get(m[1]) ?? []).filter((v) => LOCAL.test(v)))
    return values.length ? values : null
  }

  const unresolved = []
  const used = new Set()
  const resolve = (file, index, arg, callee) => {
    const at = line(file.text, index)
    const fn = enclosing(file.path, index)
    const values = valueOf(arg, constsOf(file.path))
    if (values) {
      values.forEach((v) => add(v, `${file.path}:${at}`))
      return
    }
    const bare = bareOf(arg)
    // A call that hands its own parameter on is covered by the callers of that function.
    if (fn && fn.names.includes(bare)) return
    // Something that is not a name (a field, a call, a number) is not a kind a writer function takes.
    if (/^[a-z_]\w*$/.test(bare)) {
      const local = localValues(fn, bare, index)
      if (local) {
        local.forEach((v) => add(v, `${file.path}:${at} (local ${bare})`))
        return
      }
    }
    unresolved.push({ file: file.path, at, function: fn?.name ?? '?', arg: arg.length > 60 ? `${arg.slice(0, 57)}...` : arg, callee })
  }
  for (const file of files) {
    // `Event::Unknown { kind: <expression>, ...`
    for (const m of file.text.matchAll(/Event::Unknown\s*\{\s*kind:\s*/g)) {
      const rest = file.text.slice(m.index + m[0].length)
      const arg = splitTop(rest.slice(0, rest.search(/[,}]/)))[0] ?? ''
      resolve(file, m.index, arg, undefined)
    }
    for (const name of sinks) {
      for (const c of calls(file, name)) {
        for (const p of positionsOf(file.path, name, c.args.length)) {
          if (c.args[p] !== undefined) resolve(file, c.index, c.args[p], name)
        }
      }
    }
  }
  // The table of assembled kinds: a listed call is not reported, and its kinds are added.
  const stale = []
  const left = []
  for (const u of unresolved) {
    const entry = ASSEMBLED.find((a) => u.file.endsWith(a.file) && u.function === a.function && (!a.callee || u.callee === a.callee))
    if (!entry) {
      left.push(u)
      continue
    }
    used.add(entry)
    entry.kinds().forEach((k) => add(k, `${u.file}:${u.at} (assembled: ${entry.reason})`))
  }
  for (const a of ASSEMBLED) if (!used.has(a)) stale.push(a)
  return { kinds, unresolved: left, stale }
}

/** The kinds the application writes, sorted. Throws when a call cannot be read or the table of assembled kinds is stale. */
export function auditKinds() {
  const { kinds, unresolved, stale } = auditKindSources()
  const problems = [
    ...unresolved.map((u) => `${u.file}:${u.at}: ${u.callee ?? 'Event::Unknown'}(.., ${u.arg}, ..) in ${u.function}() writes a kind that is not a literal or a constant; name it in ASSEMBLED (scripts/audit-kinds.mjs)`),
    ...stale.map((a) => `ASSEMBLED: ${a.file} ${a.function}() matches no call any more (scripts/audit-kinds.mjs)`),
  ]
  if (problems.length) throw new Error(problems.join('\n'))
  if (kinds.size < 100) throw new Error(`${kinds.size} kind(s) read, at least 100 expected; the sources have another form now`)
  return [...kinds.keys()].sort()
}

/**
 * Whether a kind says, by its name, that something was refused or failed. Such a record needs an outcome (`refused` or
 * `failed`) in `outcome_of` of the window and in `audit-rules.ts`; the shared cases of `tests/fixtures/audit-derive.json`
 * show it for each kind. A name says it with one of these words as a whole part of the name (`rdp_input_blocked`,
 * `web_crashed`, `approval_redeem_refused`): `ssh_connect_failed`, `ssh_command_blocked`, `rdp_exec_timeout`.
 */
export function saysRefusalOrFailure(kind) {
  return /(?:^|_)(?:refused|blocked|denied|failed|crashed|timeout|timed_out|cancelled|rejected)(?:_|$)/.test(kind)
}
