// The facts in groups (src/kb-facts.ts, job-fpxj): where each key goes, how a key is taken apart, that nothing a core sends is
// lost on the way to the page, the overview, the filter and what counts as changed. The keys are compared with the tables of the
// file agents read (crates/kb/src/render.rs), so a key named there has a name here, and every group, key, table and field has
// its words in both catalogues. Needs a Node that runs TypeScript files (22.18 or later).
import { readFileSync } from 'node:fs'
import { changedFacts, FAMILIES, FIELDS, filterOf, groupOf, GROUPS, groupsOf, incompleteRuns, lastRun, natural, onlyLocal, overviewOf, placeOf, recordings, SCALARS, sourcesOf, SUBJECT_GROUPS, wordsOf } from '../src/kb-facts.ts'

let failed = 0
const fail = (what) => {
  failed++
  console.error(`FAIL: ${what}`)
}
const same = (got, want, what) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) fail(`${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)
}

// ---- keys
same(placeOf('os.kernel.release'), { base: 'os.kernel.release', index: null, field: '' }, 'a key that stands alone')
same(placeOf('fs[/var/lib].use_percent'), { base: 'fs', index: '/var/lib', field: 'use_percent' }, 'a field of a file system')
same(placeOf('pkg.version[nginx]'), { base: 'pkg.version', index: 'nginx', field: '' }, 'a value without a field')
same(placeOf('ns[shop].workload[deploy/web].owner'), { base: 'ns.workload', index: 'shop / deploy/web', field: 'owner' }, 'a member of a namespace')
same(placeOf('ns[shop].exists'), { base: 'ns', index: 'shop', field: 'exists' }, 'a field of a namespace')
same(placeOf('region[eu-west-1].resource[s3:media]'), { base: 'region.resource', index: 'eu-west-1 / s3:media', field: '' }, 'a resource of a region')
same(placeOf('broken[key.without.end'), { base: 'broken[key.without.end', index: null, field: '' }, 'a bracket that is not closed')
same(['tcp/443', 'tcp/22', 'udp/53', 'tcp/8080'].sort(natural), ['tcp/22', 'tcp/443', 'tcp/8080', 'udp/53'], 'ports in the order of their numbers')

// ---- groups
same(['hw.vendor', 'net.listen[tcp/22].process', 'fs[/].type', 'svc[ssh].state', 'container.tools', 'accounts.login_shell_count', 'firewall.tools', 'k8s.version', 'ns[a].exists', 'region[x].resource[y]', 'access.ssh[22].port', 'windows.features'].map((k) => groupOf(k)), ['system', 'network', 'storage', 'services', 'containers', 'accounts', 'updates', 'cluster', 'cluster', 'cloud', 'ways', 'services'], 'the groups of known keys')
same([groupOf('whatever', 'port'), groupOf('whatever', 'role'), groupOf('whatever', 'new-subject'), groupOf('whatever', null), groupOf('whatever', 'constructor')], ['network', 'role', 'other', 'other', 'other'], "an unknown key goes by the agent's subject")
same(groupOf('net.listen[tcp/22].process', 'service'), 'network', "a known key goes by itself, whatever the subject says")

// ---- the data of a host
let n = 0
const at = (h) => `2026-12-09T${String(h).padStart(2, '0')}:00:00.000Z`
const read = (key, value, more = {}) => ({ id: `c${++n}`, key, value, collector: 'linux.x', command: 'x', collected_at: at(1), confidence: 'read', origin: null, redacted: 0, ...more })
const told = (key, value, more = {}) => ({ id: `a${++n}`, key, value, subject: 'other', basis: 'seen', protocol: 'ssh', session: 's1', author: 'claude:one', recorded_at: at(2), system_id: null, origin: null, conflict: false, collected_fact_id: null, redacted: 0, ...more })
const host = (id, collected, agent = [], more = {}) => ({ host_id: id, short_id: id, machine_name: id, collected, agent, ...more })
const web = host(
  'web',
  [
    read('os.release.pretty_name', 'Debian 12'),
    read('cpu.count', 4),
    read('fs[/].use_percent', 40),
    read('fs[/var].use_percent', 95),
    read('fs[/var].new_field', 'x'),
    read('net.listen[tcp/443].addresses', ['0.0.0.0']),
    read('net.listen[tcp/443].process', ['nginx']),
    read('net.listen[tcp/22].addresses', ['::']),
    read('net.listen[tcp/6379].addresses', ['127.0.0.1', '::1']),
    read('net.listen[tcp/9999].process', ['mystery']),
    read('svc[nginx].state', 'running'),
    read('svc[old].enabled', true),
    read('never.seen[a].b', 1),
    read('access.ssh[22].port', 22),
  ],
  [told('app.proxy', 'nginx', { subject: 'service' }), told('app.role', 'shop', { subject: 'role' }), told('cpu.count', 8, { conflict: true, collected_fact_id: 'c2', subject: 'hardware' }), told('access.ssh[22].port', 2222, { author: 'user:alice', conflict: true, basis: 'entered in the Systems view', session: null, protocol: 'other' })],
  { runs: [{ collector: 'linux.x', command: 'x', collected_at: at(3), complete: true, redacted: 0 }, { collector: 'linux.y', command: 'y', collected_at: at(4), complete: false, redacted: 0 }] },
)
const groups = groupsOf([web])
same(groups.map((g) => g.id), ['system', 'network', 'storage', 'services', 'role', 'other', 'ways'], 'the groups that hold something, in the order of the page')
const shownIds = groups.flatMap((g) => g.hosts.flatMap((h) => [...h.scalars, ...h.families.flatMap((f) => f.rows.flatMap((r) => Object.values(r.cells))), ...h.recorded.flatMap((r) => r.facts)].map((f) => f.id))).sort()
same(shownIds, [...web.collected, ...web.agent].map((f) => f.id).sort(), 'every fact is shown once')
const group = (id) => groups.find((g) => g.id === id)
same(group('storage').hosts[0].families.map((f) => [f.base, f.fields, f.rows.map((r) => r.index)]), [['fs', ['use_percent', 'new_field'], ['/', '/var']]], 'a table with the fields that were read, an unknown one last')
same(group('network').hosts[0].families[0].rows.map((r) => r.index), ['tcp/22', 'tcp/443', 'tcp/6379', 'tcp/9999'], 'ports in order')
same(group('other').hosts[0].scalars.map((f) => f.key), ['never.seen[a].b'], 'an unknown key keeps its place in "other"')
same([group('system').conflicts, group('system').byAgents, group('ways').conflicts, group('ways').byPeople, group('ways').byAgents], [1, 1, 1, 1, 0], 'who recorded what, and what is in conflict')

// ---- what one author recorded together
const three = recordings([told('b', 1), told('a', 2), told('c', 3, { recorded_at: at(5) }), told('d', 4, { author: 'claude:two', recorded_at: at(6) }), told('e', 5, { author: 'user:bob', conflict: true })])
same(three.map((r) => [r.person, r.facts.map((f) => f.key)]), [[true, ['e']], [false, ['d']], [false, ['a', 'b', 'c']]], 'the block with a conflict first, then the newest; one block for one author, session and day')
same([three[2].basis, three[1].basis], ['seen', null], 'a basis all of several share is said once')
same(recordings([told('a', 1), told('b', 1, { basis: 'other' })])[0].basis, null, 'different bases stay with their facts')

// ---- the overview
const o = overviewOf(web)
same([o.os, o.processors, o.memory, o.disk, o.ports, o.servicesRunning, o.containers, o.updates, o.cluster, o.cloud], ['Debian 12', 4, null, { mount: '/var', percent: 95 }, { all: 4, open: ['tcp/22', 'tcp/443', 'tcp/9999'] }, 1, null, null, null, null], 'the overview of a host says only what was read')
same([onlyLocal(['127.0.0.1', '::1']), onlyLocal(['127.0.0.1', '192.0.2.1']), onlyLocal(['127.0.0.53%lo']), onlyLocal([]), onlyLocal(undefined), onlyLocal(['*'])], [true, false, true, false, false, false], 'a port of this host alone; an address nobody read is not called local')
same([overviewOf(host('u', [read('updates.pending_count', 7)])).updates, overviewOf(host('u', [read('updates.pending_count', 7, { confidence: 'to_confirm' })])).updates], [{ count: 7, sure: true }, { count: 7, sure: false }], 'a number a collector is not sure of is said to be so')
same(overviewOf(host('none', [])), { os: null, kernel: null, arch: null, processors: null, memory: null, disk: null, ports: null, servicesRunning: null, containers: null, updates: null, cluster: null, cloud: null }, 'a host without facts')
const cluster = overviewOf(host('k', [read('k8s.version', 'v1.31'), read('k8s.ns.count', 9), read('ns[shop].exists', true), read('ns[shop].workload[deploy/a]', ['x'])]))
same(cluster.cluster, { version: 'v1.31', distribution: null, namespaces: 9, workloads: 1 }, 'the overview of a cluster')

// ---- the sources, also of a core that does not say when they ran
same(sourcesOf(web).map((s) => [s.collector, s.at, s.complete]), [['linux.x', at(3), true], ['linux.y', at(4), false]], 'the collectors with their last run')
same([lastRun([web]), incompleteRuns([web])], [at(4), 1], 'the newest run, and how many are not complete')
const older = { ...web, runs: undefined }
same([sourcesOf(older).map((s) => [s.collector, s.at, s.complete]), lastRun([older]), incompleteRuns([older])], [[['linux.x', null, true]], null, 0], 'without the runs the collectors come from the facts, without a time')

// ---- the filter
const keep = filterOf([web], (h, f) => `${h.machine_name} ${f.key} ${f.value}`)
const left = (typed) => groupsOf([web], keep(wordsOf(typed))).flatMap((g) => g.hosts.flatMap((h) => [...h.scalars.map((f) => f.key), ...h.families.flatMap((f) => f.rows.map((r) => `${f.base} ${r.index} ${Object.keys(r.cells)}`)), ...h.recorded.flatMap((r) => r.facts.map((f) => f.key))]))
same(left('NGINX 443'), ['net.listen tcp/443 addresses,process'], 'a row stays whole when one of its cells matches')
same(left('nothing'), [], 'nothing left')
same(left('  ').length, 16, 'without words everything stays')

// ---- what changed
const now = { ...web, collected: [...web.collected.map((f) => (f.key === 'cpu.count' ? { ...f, value: 6, id: 'new1' } : { ...f })), read('mem.total_bytes', 1, { id: 'new2' })] }
same([...changedFacts([web], [now])].sort(), ['web-new1', 'web-new2'], 'a new value and a new fact')
same([...changedFacts([web], [structuredClone(web)])], [], 'the same facts read again')
same([...changedFacts([web], [web, host('db', [read('cpu.count', 1)])])], [], 'a host that was not there before is not a change')

// ---- the same tables as the file agents read
const render = readFileSync(new URL('../../crates/kb/src/render.rs', import.meta.url), 'utf8').replace(/\r\n/g, '\n')
const part = (name) => render.match(new RegExp(`const ${name}:[^=]*= &\\[\\n([\\s\\S]*?)\\n\\];`))?.[1] ?? ''
const labels = [...part('SCALAR_LABELS').matchAll(/\("([^"]+)", "[^"]+"\)/g)].map((m) => m[1])
const families = [...part('FAMILIES').matchAll(/^ {4}\("([^"]+)", "[^"]+", "[^"]+", &\[(.*)\]\),$/gm)].map((m) => [m[1], [...m[2].matchAll(/\("([^"]*)", "[^"]*"\)/g)].map((f) => f[1])])
const sections = [...part('SECTIONS').matchAll(/&\[([^\]]*(?:\[[^\]]*)*)\]\)/g)].flatMap((m) => [...m[1].matchAll(/"([^"]+)"/g)].map((p) => p[1]))
if (labels.length < 40 || families.length < 20 || sections.length < 25) fail(`the tables of render.rs were not found (${labels.length} labels, ${families.length} families, ${sections.length} sections): the pattern of this check no longer fits them`)
for (const key of labels) if (!SCALARS.includes(key)) fail(`render.rs names the key ${key}, the page does not (SCALARS)`)
for (const [base, fields] of families) {
  if (!FAMILIES[base]) fail(`render.rs has the table ${base}, the page does not (FAMILIES)`)
  else for (const f of fields) if (!FAMILIES[base].includes(f)) fail(`render.rs names the field ${base}.${f}, the page does not (FAMILIES)`)
}
for (const prefix of sections) if (groupOf(prefix) === 'other') fail(`render.rs has a section for ${prefix}, the page puts it into "other" (PREFIXES)`)
// The subjects an agent can name.
const model = readFileSync(new URL('../../crates/kb/src/model.rs', import.meta.url), 'utf8')
const subjects = [...(model.match(/pub enum Subject \{([\s\S]*?)\n\}/)?.[1] ?? '').matchAll(/^\s*([A-Z][A-Za-z]*),/gm)].map((m) => m[1].toLowerCase())
if (subjects.length < 10) fail('the subjects were not found in model.rs')
for (const s of subjects) if (!SUBJECT_GROUPS[s]) fail(`agents can name the subject ${s}, the page has no group for it (SUBJECT_GROUPS)`)

// ---- the words
const keyOf = (id) => id.replace(/[^a-z0-9]+/gi, '_')
for (const l of ['en', 'pl']) {
  const { fact } = JSON.parse(readFileSync(new URL(`../src/locales/${l}.json`, import.meta.url), 'utf8')).kb
  for (const g of GROUPS) if (!fact.group[g]) fail(`${l}: the group ${g} has no name`)
  for (const key of SCALARS) if (!fact.label[keyOf(key)]) fail(`${l}: the key ${key} has no name`)
  for (const f of FIELDS) if (!fact.field[f]) fail(`${l}: the field ${f} has no name`)
  for (const [base, fields] of Object.entries(FAMILIES)) {
    const words = fact.family[keyOf(base)]
    if (!words?.title || !words.index) fail(`${l}: the table ${base} has no title or no name of its first column`)
    if (fields.includes('') && !words?.value) fail(`${l}: the table ${base} has no name for its value`)
  }
  for (const key of Object.keys(fact.label)) if (!SCALARS.some((s) => keyOf(s) === key)) fail(`${l}: the name of ${key} is not used`)
}

if (failed) process.exit(1)
console.log(`kb facts OK: ${GROUPS.length} groups, ${SCALARS.length} keys and ${Object.keys(FAMILIES).length} tables with their names, compared with ${labels.length} keys and ${families.length} tables of the file agents read`)
