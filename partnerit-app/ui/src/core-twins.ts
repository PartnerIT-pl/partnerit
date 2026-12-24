// Entries of the list of cores that lead to one core (two addresses of one computer, or the web and SSH). Such a core
// keeps one key of this window, and a single sign-on stops when it meets one. Only types are imported, so a script can
// run this file (scripts/check-core-entries.mjs).
import type { CoreRow } from './api'

interface Named {
  instance: string
  host: string | null
  account: string | null
}

/** The core behind an entry: as the link says now, else as it said when the window paired. */
function behind(row: CoreRow): Named | null {
  if (row.link?.state === 'linked') return { instance: row.link.instance, host: row.link.host ?? null, account: row.link.account ?? null }
  return row.core ? { instance: row.core.instance, host: row.core.host, account: row.core.account } : null
}

/** The other entries that lead to the core of `row`. A copied machine has the instance of its original, so a host or an
 *  account that both name and that differs makes it another core. */
export function twinsOf(rows: readonly CoreRow[], row: CoreRow): CoreRow[] {
  const own = behind(row)
  if (!own?.instance) return []
  const same = (a: string | null, b: string | null) => !a || !b || a.toLowerCase() === b.toLowerCase()
  return rows.filter((r) => {
    if (r.id === row.id) return false
    const other = behind(r)
    return Boolean(other && other.instance === own.instance && same(other.host, own.host) && same(other.account, own.account))
  })
}

/** What an entry with a twin offers: the twin to use instead, when it is not in use already, and whether the entry can be
 *  removed. The entry in use offers it only when its sign-in stopped because of the twin (`stopped`). */
export function twinActions(row: CoreRow, twins: readonly CoreRow[], stopped: boolean): { use: CoreRow | null; remove: boolean } {
  if (!twins.length || (row.active && !stopped)) return { use: null, remove: false }
  return { use: twins.some((r) => r.active) ? null : twins[0], remove: row.transport !== 'local' }
}
