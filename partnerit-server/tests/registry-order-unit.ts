// Unit checks of the order of the hosts in a registry lookup (server/lib/registry.ts byLastSeen). Run by tests/e2e.sh as
// `npx tsx tests/registry-order-unit.ts`; prints one PASS/FAIL line per assertion, exits 1 on a failure.
import { byLastSeen } from '../server/lib/registry'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const ids = (hosts: Array<{ hostId: string }>) => hosts.map((h) => h.hostId).join()
const seen: Record<string, number> = { a: 100, b: 200, c: 200, d: 0 }
const at = (id: string) => seen[id] ?? 0

check(ids(byLastSeen([{ hostId: 'a' }, { hostId: 'b' }], at)) === 'b,a', 'the most recently seen host comes first')
check(ids(byLastSeen([{ hostId: 'c' }, { hostId: 'b' }], at)) === 'b,c' && ids(byLastSeen([{ hostId: 'b' }, { hostId: 'c' }], at)) === 'b,c', 'hosts seen at the same time are ordered by host id, whatever their input order')
check(ids(byLastSeen([{ hostId: 'd' }, { hostId: 'x' }, { hostId: 'a' }], at)) === 'a,d,x', 'hosts never seen come last, by host id')
const input = [{ hostId: 'a' }, { hostId: 'b' }]
byLastSeen(input, at)
check(ids(input) === 'a,b', 'the input list is not changed')
process.exit(fails ? 1 : 0)
