// Notices when the server's copy of the family `access.*` drifts from the application's: reads the lists and limits from
// partnerit-app/crates/kb/src/access.rs and compares them with server/lib/models/access.ts. No server and no database. Where the
// Rust file is not there (the container image holds the server alone) it says so and passes nothing. Run by tests/e2e.sh as
// `npx tsx tests/access-drift-unit.ts`.
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import * as server from '../server/lib/models/access'

const file = fileURLToPath(new URL('../../partnerit-app/crates/kb/src/access.rs', import.meta.url))
if (!existsSync(file)) {
  console.log(`SKIP: ${file} is not here, so the lists of access.ts are not compared with the application's`)
  process.exit(0)
}
const rust = readFileSync(file, 'utf8')

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const same = (name: string, theirs: unknown, ours: unknown) => check(theirs !== undefined && JSON.stringify(theirs) === JSON.stringify(ours), `${name} is the application's`, `access.rs ${JSON.stringify(theirs)}, access.ts ${JSON.stringify(ours)}`)

const strings = (text: string | undefined): string[] | undefined => text?.match(/"[^"]*"/g)?.map((s) => s.slice(1, -1))
const list = (name: string) => strings(new RegExp(`const ${name}: \\[&str; \\d+\\] = \\[([^\\]]*)\\]`).exec(rust)?.[1])
const number = (name: string) => {
  const found = new RegExp(`const ${name}: usize = (\\d+);`).exec(rust)?.[1]
  return found === undefined ? undefined : Number(found)
}

same('the protocols', list('ACCESS_PROTOCOLS'), server.ACCESS_PROTOCOLS)
same('the fields of a way into a host', list('ACCESS_FIELDS'), server.ACCESS_FIELDS)
same('the protocols of bindings', list('BINDING_PROTOCOLS'), server.BINDING_PROTOCOLS)
same('the fields of a context', list('K8S_FIELDS'), server.K8S_FIELDS)
same('the fields of a profile', list('CLOUD_FIELDS'), server.CLOUD_FIELDS)
same('the states of a binding', list('BINDING_STATES'), server.BINDING_STATES)
same('the kinds of login', list('LOGINS'), server.LOGINS)
same('what an entry is not made of', list('BOOKKEEPING_FIELDS'), server.BOOKKEEPING_FIELDS)
same('the longest summary of rights', number('MAX_RIGHTS_BYTES'), server.MAX_RIGHTS_BYTES)
same('the longest id', number('MAX_ACCESS_ID'), server.MAX_ACCESS_ID)
same('what a connection goes through', list('ROUTE_FIELDS'), server.ROUTE_FIELDS)
same('what nobody confirms', strings(/fn confirmable\(field: &str\) -> bool \{\s*!matches!\(field, ([^)]*)\)/.exec(rust)?.[1]), server.UNCONFIRMABLE_FIELDS)

same('what the person cannot empty', strings(/match field \{\s*([^=]*)=> false,\s*"address"/.exec(rust)?.[1]), server.NEVER_CLEARED)

// `match protocol.as_str() { "web" => [..], .., _ => [..] }`
const arms = /let identifying = match protocol\.as_str\(\) \{([\s\S]*?)\};/.exec(rust)?.[1] ?? ''
const parsed = [...arms.matchAll(/(?:"(\w+)"|_) => \[([^\]]*)\]/g)]
check(parsed.length === 5, 'the identifying fields are read from access.rs', String(parsed.length))
for (const [, protocol, fields] of parsed) same(`what identifies a ${protocol ?? 'machine'} entry`, strings(fields), server.identifyingFields(protocol ?? 'ssh'))

process.exit(fails > 0 ? 1 : 0)
