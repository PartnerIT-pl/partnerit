// What "Confirm and connect" sends to the core and says about it (src/access-confirm.ts, job-49zc): only the value the entry
// shows is confirmed, never one that lost to it, and each origin has its own words in both languages.
// Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { isStaleEntry, originText, shownEntry, toConfirm, unconfirmed } from '../src/access-confirm.ts'

let failed = 0
const same = (got, want, what) => {
  if (JSON.stringify(got) === JSON.stringify(want)) return
  failed++
  console.error(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)
}
const src = (fact_id, field, kind, confidence = null, more = {}) => ({ fact_id, field, kind, value: fact_id, date: '2026-12-14', basis: 'the basis', confidence, ...more })
const entry = (...sources) => ({ needs_confirmation: true, sources })

// The address was read by this core, another core and an agent say another one, and an agent chose the route.
const read = src('read', 'url', 'connection', 'read')
const theirs = src('theirs', 'url', 'connection', 'to_confirm', { elsewhere: true })
const agents = src('agents', 'url', 'agent', null, { author: 'claude:conv' })
const via = src('via', 'via', 'connection', 'to_confirm', { by_agent: true })
same(toConfirm(entry(read, theirs, agents, via)), ['via'], 'an address this core read keeps its place')
same(toConfirm(entry(theirs, agents, via)), ['theirs', 'via'], 'of two unconfirmed addresses only the one shown')
same(toConfirm(entry(src('mine', 'url', 'person'), agents, via)), ['via'], "the person's own needs no confirmation")
same(toConfirm({ ...entry(agents), needs_confirmation: false }), [], 'an entry that does not wait')
same(unconfirmed(entry(read, via)).map((s) => s.field), ['via'], 'the note names the route, not the address')

// What the core compares with its entry before it opens it (`Shown` in crates/services/src/person_entry.rs, which refuses a
// field it does not know): every value the dialog showed, and null for one the entry does not have.
const plain = { protocol: 'web', id: 'main', address: null, port: null, display: null, url: 'https://pve.example.test:8006/', account: null, domain: null, via: 'tester@jump.example.test:22', kubernetes: null, gcp_iap: 'zone-a/vm:80', label: 'PVE' }
same(
  shownEntry(plain, ''),
  { address: null, port: null, display: null, url: plain.url, account: null, domain: null, via: plain.via, kubernetes: null, awsSsm: null, gcpIap: plain.gcp_iap, azureBastion: null, core: null, serialPort: null, line: null, readyLines: null, binding: null },
  'the entry as shown',
)
const port = { ...plain, protocol: 'serial', core: 'tester@lab.example.test (core-fake)', serial_port: '/dev/ttyUSB0', line: '9600 8N1' }
same([shownEntry(port).core, shownEntry(port).serialPort, shownEntry(port).line], [port.core, port.serial_port, port.line], 'the serial port as shown')
same(shownEntry(plain, 'prod').binding, 'prod', 'the link shown for the forward')
const rust = readFileSync(new URL('../../crates/services/src/person_entry.rs', import.meta.url), 'utf8')
const fields = [...rust.slice(rust.indexOf('pub struct Shown {'), rust.indexOf('impl Shown')).matchAll(/pub (\w+):/g)].map((m) => m[1].replace(/_(\w)/g, (_, c) => c.toUpperCase()))
same(Object.keys(shownEntry(plain)), fields, 'the fields the core knows')
same(['entry_changed', 'needs_confirmation', 'no_entry', 'launch_failed', undefined].map(isStaleEntry), [true, true, true, false, false], 'when the dialog reads the ways in again')

for (const [lang, configuration] of [['en', 'configuration'], ['pl', 'konfiguracji']]) {
  const catalogue = JSON.parse(readFileSync(new URL(`../src/locales/${lang}.json`, import.meta.url), 'utf8'))
  const find = (key) => key.split('.').reduce((o, k) => o?.[k], catalogue)
  const t = (key, named = {}) => (typeof find(key) === 'string' ? find(key).replace(/\{(\w+)\}/g, (m, n) => named[n] ?? m) : `<${key}>`)
  const say = (s) => originText(t, s, (d) => d, (a) => a.replace(/^claude:.*/, 'Claude Code'))
  const texts = {
    configuration: say(src('c', 'port', 'configuration', 'to_confirm')),
    'an agent’s session': say(via),
    'another core': say(theirs),
    'an agent’s session of another core': say({ ...theirs, by_agent: true }),
    'a person of another core': say(src('p', 'url', 'agent', null, { author: 'user:bob.example', elsewhere: true })),
    'an agent': say(agents),
  }
  for (const [what, text] of Object.entries(texts)) {
    same(/[<>{}]|user:/.test(text) || !text.includes('2026-12-14'), false, `${lang}, ${what}: every word is filled in ("${text}")`)
    same(text.includes(configuration), what === 'configuration', `${lang}, ${what}: says "${configuration}" ("${text}")`)
  }
  same(new Set(Object.values(texts)).size, 5, `${lang}: each origin has its own words`)
  for (const f of ['address', 'port', 'display', 'url', 'via', 'kubernetes', 'aws_ssm', 'gcp_iap', 'azure_bastion', 'core', 'serial_port', 'line', 'product', 'label', 'account', 'domain'])
    same(typeof find(`connect.field.${f}`), 'string', `${lang}: the field ${f} has a name`)
}

if (failed) process.exit(1)
console.log('access confirmation OK')
