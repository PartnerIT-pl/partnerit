// Unit checks of the query-string parsing of the manager API (server/lib/manager/params.ts) that need no server or
// database. Run by tests/e2e.sh as `npx tsx tests/params-unit.ts`; prints one PASS/FAIL line per assertion, exits 1 on a failure.
import { listParams, ParamError, time, timeEnd } from '../server/lib/manager/params'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const refuses = (run: () => unknown) => {
  try {
    run()
    return false
  } catch (error) {
    return error instanceof ParamError
  }
}

// A date alone is the start of its day for `from` and the end of it for `to`.
check(time({ from: '2026-12-01' }, 'from')?.toISOString() === '2026-12-01T00:00:00.000Z', 'a bare date as `from` is the start of that day (UTC)')
check(timeEnd({ to: '2026-12-01' }, 'to')?.toISOString() === '2026-12-01T23:59:59.999Z', 'a bare date as `to` is the last millisecond of that day (UTC), so the whole day is included')
check(timeEnd({ to: '2026-12-31' }, 'to')?.toISOString() === '2026-12-31T23:59:59.999Z', 'the end of a month-end day stays in that day')
check(timeEnd({ to: '2026-12-01T10:30:00Z' }, 'to')?.toISOString() === '2026-12-01T10:30:00.000Z', 'a date-time as `to` is taken as it is')
check(timeEnd({ to: '2026-12-01T00:00:00Z' }, 'to')?.toISOString() === '2026-12-01T00:00:00.000Z', 'midnight written out is not widened to the day')
check(timeEnd({}, 'to') === undefined && timeEnd({ to: '' }, 'to') === undefined, 'no `to` stays no filter')
check(refuses(() => timeEnd({ to: '2026-13-45' }, 'to')) && refuses(() => timeEnd({ to: 'yesterday' }, 'to')), 'a `to` that is not a date is refused')

// Paging bounds, with the larger page of a view that allows it.
check(listParams({}, ['a'] as const, 'a').limit === 50, 'the default page size is 50')
check(refuses(() => listParams({ limit: '500' }, ['a'] as const, 'a')), 'a page of 500 is refused by default')
check(listParams({ limit: '500' }, ['a'] as const, 'a', 'desc', { max: 500 }).limit === 500, 'a view may allow a larger page')
check(listParams({}, ['a'] as const, 'a', 'desc', { max: 500, default: 100 }).limit === 100, 'a view may set its own default page size')
check(listParams({ page: '3', limit: '25' }, ['a'] as const, 'a').offset === 50, 'the offset follows page and limit')

process.exit(fails ? 1 : 0)
