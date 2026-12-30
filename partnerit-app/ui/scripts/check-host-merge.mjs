// The rules of merging two host records (src/host-merge-rules.ts, job-0umt): which way round the preview starts and what
// turning it does, which doubts are serious and need the person's word, and that an absorbed record's identifier leads to the
// kept host and is told of once. Needs a Node that runs TypeScript files (22.18 or later).
import { candidates, directionNote, doubtsOf, followDialogs, isNews, keptOf, likeness, mergeBook, mergesOf, sameHost, mustConfirm, swapped, twoNames, usualWay, workspaceStays } from '../src/host-merge-rules.ts'

let failed = 0
const same = (got, want, what) => {
  if (JSON.stringify(got) === JSON.stringify(want)) return
  failed++
  console.error(`FAIL: ${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`)
}
const host = (host_id, more = {}) => ({ host_id, short_id: host_id, machine_name: null, address: null, addresses: [], first_seen: null, last_seen: null, system_ids: [], duplicate_of: [], ...more })

// ---- the direction
const pair = { keep: 'a', absorb: 'b' }
same(swapped(swapped(pair)), pair, 'turning twice is the same pair')
same(usualWay(pair, { suggest_swap: true }, true), { keep: 'b', absorb: 'a' }, 'a record that was just chosen starts the usual way round')
same(usualWay(pair, { suggest_swap: true }, false), null, 'afterwards the direction is the person\'s')
same(usualWay(pair, { suggest_swap: false }, true), null, 'without a suggestion the shown host stays')
same([directionNote({ suggest_swap: false }, true), directionNote({ suggest_swap: true }, false), directionNote({ suggest_swap: false }, false)], ['usual', 'unusual', null], 'the reason for the direction')

// ---- the doubts
const key = (kind, algorithm) => ({ code: 'keys', kind, algorithm, keep: ['x'], absorb: ['y'] })
const names = { code: 'machine_names', keep: 'web01', absorb: 'db01' }
const given = { code: 'given_names', keep: 'Shop', absorb: 'Front' }
const d = doubtsOf([names, key('ssh-host-key', 'ED25519'), key('ssh-host-key', 'RSA'), key('rdp-certificate', 'x509'), given])
same([d.names, d.keys.map((k) => [k.kind, k.rows.map((r) => r.algorithm)]), d.minor], [names, [['ssh-host-key', ['ED25519', 'RSA']], ['rdp-certificate', ['x509']]], [given]], 'the keys of one kind are one doubt')
same([[names], [key('ssh-host-key', 'RSA')], [given], []].map((differences) => mustConfirm({ differences, proven: false })), [true, true, false, false], 'only different names of machines and keys need the tick')
same(mustConfirm({ differences: [names], proven: true }), false, 'a proven merge needs no tick')
const inWs = (id, system_ids, workspaces) => host(id, { system_ids, workspaces })
same([
  workspaceStays({ keep: inWs('a', ['s'], []), absorb: inWs('b', ['t'], ['w']) }),
  workspaceStays({ keep: inWs('a', ['s'], []), absorb: inWs('b', [], ['w']) }),
  workspaceStays({ keep: inWs('a', [], []), absorb: inWs('b', [], ['w']) }),
], [true, false, true], 'a workspace of the systems moves; one of the record alone only to a host without any')

same(twoNames({ name: 'web01', short: '1' }, { name: 'web01', short: '2' }), { keep: 'web01 (1)', absorb: 'web01 (2)' }, 'two equal names are told apart')
same(twoNames({ name: 'web01', short: '1' }, { name: 'db01', short: '2' }), { keep: 'web01', absorb: 'db01' }, 'different names stand alone')

// ---- the likely records first
const web = host('web', { machine_name: 'web01.example.test', addresses: ['web01.example.test:22', '192.0.2.10:22'], duplicate_of: [{ host_id: 'clone', machine_name: 'web02', kinds: ['ssh-host-key'] }] })
const list = [host('x', { machine_name: 'db01' }), host('clone', { machine_name: 'web02' }), host('named', { given_name: 'WEB01', addresses: ['192.0.2.77:22'] }), web, host('at', { addresses: ['192.0.2.10:3389'] })]
same(candidates(web, list).map((c) => [c.host.host_id, c.why]), [['at', 'address'], ['named', 'name'], ['clone', 'key'], ['x', null]], 'the same address, the same name, a shared key, then the rest')
same(likeness(host('p', { addresses: ['192.0.2.1:22'] }), host('q', { addresses: ['192.0.2.2:22'] })), null, 'two addresses of one network are no likeness')
same(likeness(host('p', { addresses: ['[2001:db8::1]:22'] }), host('q', { addresses: ['[2001:db8::1]:3389'] })), 'address', 'an IPv6 address at another port')

// ---- after a merge
const book = mergeBook()
const view = (kept, absorbed, by = 'agent') => ({ kept: host(kept), absorbed: { host_id: absorbed, short_id: absorbed, label: absorbed }, by, agent: null, how: null })
same([book.take(view('b', 'a')), book.follow('a'), book.follow('b'), book.absorbed('a'), book.absorbed('b')], [true, 'b', 'b', true, false], 'the absorbed identifier leads to the kept one')
same(book.take(view('b', 'a')), false, 'the event and the reading after a gap are one merge')
same([book.take(view('c', 'b')), book.follow('a')], [true, 'c'], 'a merge after a merge is followed to its end')
same([book.take(view('a', 'c')), book.follow('a')], [false, 'c'], 'a circle is not taken in')
same([isNews({ by: 'agent' }), isNews({ by: 'person' }), isNews({ by: 'partnerit' })], [true, false, false], "only an agent's merge is announced")
book.reset()
same(book.follow('a'), 'a', 'nothing is left after the login ended')

// ---- the dialogs that are open during a merge
const dialogs = () => ({ connect: { hostId: 'a' }, entry: { hostId: 'a' }, ask: { hostId: 'a' } })
const during = dialogs()
same([followDialogs(during, 'a', 'b'), during.connect.hostId, during.ask.hostId, during.entry.hostId], [true, 'b', 'b', 'a'], 'the form of a way in stays with the absorbed record, where the core refuses it')
const form = { connect: null, entry: { hostId: 'a' }, ask: null }
same([followDialogs(form, 'a', 'b'), form.entry.hostId, followDialogs(dialogs(), 'x', 'b')], [false, 'a', false], 'nothing else follows')

// ---- what the audit log tells of merges
const log = [{ kept: 'c', absorbed: 'b' }, { kept: 'b', absorbed: 'a' }, { kept: 7, absorbed: 'x' }].map((data) => ({ data }))
const into = mergesOf([...log, { data: null }])
same(into, { a: 'b', b: 'c' }, 'the merges of the log, read newest first; a record without the two is passed over')
same([keptOf(into, 'a'), keptOf(into, 'c'), keptOf(into, 'z')], ['c', 'c', 'z'], 'each leads to the last one')
same([sameHost(into, ['a']).sort(), sameHost(into, ['c']).sort(), sameHost(into, ['z']), sameHost(into, [])], [['a', 'b', 'c'], ['a', 'b', 'c'], ['z'], []], 'a filter by one of them finds the records of all, and nothing of another host')
same(mergesOf([{ data: { kept: 'a', absorbed: 'b' } }, { data: { kept: 'b', absorbed: 'a' } }]), { a: 'b' }, 'a circle in the log is not taken in')

if (failed) process.exit(1)
console.log('host merge: ok')
