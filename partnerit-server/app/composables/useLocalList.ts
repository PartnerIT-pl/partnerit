// A list whose endpoint gives every row at once and neither filters, sorts nor pages (the users and the devices of the
// administration). The state of the list still lives in the address through useListQuery, exactly as on the lists the
// server pages; this composable applies it to the rows in the browser.
import type { ListQuery } from './useListQuery'

export interface LocalRules<T> {
  /** Does the row pass the filters of the address. */
  match: (row: T, values: Record<string, string>) => boolean
  /** The value a row is ordered by, per sort key. */
  keys: Record<string, (row: T) => string | number | null>
  /** Per sort key, how the rows without the value are ordered among themselves (they still come last), so that rows
   *  that belong together stay together. */
  absent?: Record<string, (row: T) => string>
}

export function useLocalList<T>(list: ListQuery, rows: () => readonly T[], rules: LocalRules<T>) {
  const { locale } = useI18n()

  const filtered = computed(() => {
    const found = rows().filter((row) => rules.match(row, list.values.value))
    const key = rules.keys[list.sort.value]
    if (!key) return found
    const absent = rules.absent?.[list.sort.value]
    const collator = new Intl.Collator(locale.value, { numeric: true, sensitivity: 'base' })
    const direction = list.order.value === 'asc' ? 1 : -1
    return found.sort((a, b) => {
      const x = key(a)
      const y = key(b)
      // A row without the value comes last in either order.
      if (x === null || y === null) {
        if (x !== y) return x === null ? 1 : -1
        return absent ? collator.compare(absent(a), absent(b)) : 0
      }
      return direction * (typeof x === 'number' && typeof y === 'number' ? x - y : collator.compare(String(x), String(y)))
    })
  })

  const shown = computed(() => filtered.value.slice((list.page.value - 1) * list.limit.value, list.page.value * list.limit.value))

  return { filtered, shown }
}

/** Does the text hold the words typed into a "contains" filter, whatever their case. */
export function holds(text: string, typed: string): boolean {
  return typed === '' || text.toLocaleLowerCase().includes(typed.toLocaleLowerCase())
}
