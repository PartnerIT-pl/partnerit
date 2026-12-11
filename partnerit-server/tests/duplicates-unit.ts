// Unit checks of the clone marks of the registry (server/lib/registry.ts sameMachineName, foldDuplicates). Run by
// tests/e2e.sh as `npx tsx tests/duplicates-unit.ts`; prints one PASS/FAIL line per assertion, exits 1 on a failure.
import { foldDuplicates, sameMachineName, type FingerprintPair } from '../server/lib/registry'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const pair = (hostId: string, name: string | null, otherId: string, otherName: string | null, kind = 'ssh-host-key'): FingerprintPair => ({ hostId, name, otherId, otherName, kind })
const all = () => 'x'

check(sameMachineName('Web1', 'web1') && sameMachineName('web1', 'WEB1.example') && sameMachineName(' web1.example ', 'web1'), 'case and a qualified form are one machine name')
check(!sameMachineName('web1', 'web2') && !sameMachineName('web1.a.example', 'web1.b.example') && !sameMachineName('web1', 'web10'), 'other names, other qualifications and other prefixes differ')

// Two hosts, one key, different names: each lists the other.
const both = foldDuplicates([pair('h1', 'web1', 'h2', 'web2'), pair('h2', 'web2', 'h1', 'web1')], (id) => (id === 'h1' ? 'web1' : 'web2'))
check(JSON.stringify(both.get('h1')) === '[{"host_id":"h2","machine_name":"web2","kinds":["ssh-host-key"]}]' && both.get('h2')?.[0]?.host_id === 'h1', 'two hosts with one key and different names list each other', JSON.stringify([...both]))

// The same name, an unnamed host: no clone.
check(foldDuplicates([pair('h1', 'web1', 'h2', 'WEB1'), pair('h1', 'web1', 'h3', null), pair('h4', null, 'h1', 'web1')], all).size === 0, 'the same machine name and an unnamed host are not clones')

// Kinds: both kinds shared come in the fixed order, one entry per other host.
const kinds = foldDuplicates([pair('h1', 'a', 'h2', 'b', 'rdp-certificate'), pair('h1', 'a', 'h2', 'b', 'ssh-host-key')], all)
check(kinds.get('h1')?.length === 1 && kinds.get('h1')![0].kinds.join() === 'ssh-host-key,rdp-certificate', 'the shared kinds of one other host are one entry, SSH key first', JSON.stringify([...kinds]))

// A host the caller may not read is counted without name or id, after the readable ones.
const hidden = foldDuplicates(
  [pair('h1', 'a', 'h3', 'zeta'), pair('h1', 'a', 'h2', 'secret'), pair('h1', 'a', 'h4', 'alpha'), pair('h1', 'a', 'h5', 'other')],
  (id) => ({ h3: 'zeta', h4: 'alpha' } as Record<string, string>)[id] ?? null,
)
const list = hidden.get('h1') ?? []
check(list.length === 4 && list[0].machine_name === 'alpha' && list[1].machine_name === 'zeta' && list.slice(2).every((e) => 'hidden' in e && Object.keys(e).sort().join() === 'hidden,kinds'),
  'readable clones come first by name; unreadable ones are only {hidden: true, kinds}', JSON.stringify(list))
check(!JSON.stringify(list).includes('secret') && !JSON.stringify(list).includes('h2') && !JSON.stringify(list).includes('h5'), 'neither the name nor the id of an unreadable clone is in the answer')
process.exit(fails ? 1 : 0)
