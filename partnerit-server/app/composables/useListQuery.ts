// The state of a list lives in the address bar: filters, sort, page and page size are the query of the page, under the
// names the API uses. A view can therefore be linked, and Back returns to the previous filter. The API refuses a
// parameter it does not know (400), so only the names a view declares are ever passed on; anything else in the address
// is ignored. A value the API does not accept is passed on as it is, and the view shows the API's refusal.
import type { RouteLocationRaw } from 'vue-router'

export const PAGE_SIZES = [25, 50, 100, 200] as const
const DEFAULT_PAGE_SIZE = 50

export interface ListSpec {
  /** Filter parameters of the endpoint that the view offers. */
  filters: readonly string[]
  /** Those of them that are the end of a period: a bare date means the whole day. */
  until?: readonly string[]
  /** The sort keys of the endpoint; empty for a view whose endpoint does not sort or page (a report). */
  sorts: readonly string[]
  defaultSort: string
  defaultOrder: 'asc' | 'desc'
  /** Sort keys that start with the newest or largest first when chosen. */
  descendingFirst?: readonly string[]
}

export type Order = 'asc' | 'desc'

export function useListQuery(spec: ListSpec) {
  const route = useRoute()
  const router = useRouter()
  const one = (name: string): string => param(route.query[name])

  const values = computed<Record<string, string>>(() => Object.fromEntries(spec.filters.map((name) => [name, one(name)])))
  const active = computed(() => spec.filters.filter((name) => one(name) !== ''))
  const sort = computed(() => (spec.sorts.includes(one('sort')) ? one('sort') : spec.defaultSort))
  const order = computed<Order>(() => {
    const given = one('order')
    if (given === 'asc' || given === 'desc') return given
    return sort.value === spec.defaultSort ? spec.defaultOrder : firstOrder(sort.value)
  })
  const page = computed(() => (/^[1-9]\d{0,6}$/.test(one('page')) ? Number(one('page')) : 1))
  const limit = computed(() => {
    const given = Number(one('limit'))
    return (PAGE_SIZES as readonly number[]).includes(given) ? given : DEFAULT_PAGE_SIZE
  })

  function firstOrder(column: string): Order {
    return spec.descendingFirst?.includes(column) ? 'desc' : 'asc'
  }

  /** The declared filters that have a value, as the API reads them (the end of a period is the end of its day). */
  const filterQuery = computed<Record<string, string>>(() => {
    const query: Record<string, string> = {}
    for (const name of spec.filters) {
      const value = one(name)
      if (value !== '') query[name] = spec.until?.includes(name) ? endOfDay(value) : value
    }
    return query
  })

  /** The query of the API call: the filters, and the list parameters, always explicit. */
  const apiQuery = computed<Record<string, string | number>>(() => {
    const query: Record<string, string | number> = { ...filterQuery.value }
    query.sort = sort.value
    query.order = order.value
    query.page = page.value
    query.limit = limit.value
    return query
  })

  /** The address of this view with some parameters changed; defaults and empty values stay out of the address. */
  function location(change: Record<string, string | number | undefined>): RouteLocationRaw {
    const next: Record<string, string> = {}
    const listed = spec.sorts.length ? { sort: sort.value, order: order.value, page: page.value, limit: limit.value } : {}
    const merged: Record<string, string | number | undefined> = { ...values.value, ...listed, ...change }
    for (const [name, value] of Object.entries(merged)) {
      if (value === undefined || value === '') continue
      if (name === 'page' && Number(value) === 1) continue
      if (name === 'limit' && Number(value) === DEFAULT_PAGE_SIZE) continue
      next[name] = String(value)
    }
    if (next.sort === spec.defaultSort && next.order === spec.defaultOrder) {
      delete next.sort
      delete next.order
    }
    return { path: route.path, query: next }
  }

  /** Sorting by a column: a second choice of the same column turns the order round. */
  function sortTo(column: string): RouteLocationRaw {
    const nextOrder: Order = sort.value === column ? (order.value === 'asc' ? 'desc' : 'asc') : firstOrder(column)
    return location({ sort: column, order: nextOrder, page: 1 })
  }

  const cleared = computed<RouteLocationRaw>(() => location(Object.fromEntries(spec.filters.map((name) => [name, undefined])) as Record<string, undefined>))

  return {
    spec,
    values,
    active,
    sort,
    order,
    page,
    limit,
    filterQuery,
    apiQuery,
    location,
    sortTo,
    cleared,
    pageTo: (n: number) => location({ page: n }),
    limitTo: (n: number) => location({ limit: n, page: 1 }),
    /** The filter form was submitted: its values replace the filters, and the list starts again at the first page. */
    apply: (form: Record<string, string>) => router.push(location({ ...Object.fromEntries(spec.filters.map((name) => [name, (form[name] ?? '').trim()])), page: 1 })),
  }
}

export type ListQuery = ReturnType<typeof useListQuery>
