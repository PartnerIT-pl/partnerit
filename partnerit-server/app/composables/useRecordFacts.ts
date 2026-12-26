// All current facts of one cluster or account in one system (GET .../systems/<id>/facts?host=<record>): the endpoint gives them by
// pages of at most 200, and the tables of a cluster need them together. They are read when `load` is first called (the block
// was opened). At most `MAX_PAGES` pages are read; `total` then says how many there are.
import type { Fact, Page } from '~/utils/api-types'

const PAGE = 200
const MAX_PAGES = 10

export function useRecordFacts(system: () => string, record: () => string) {
  const session = useSession()
  const facts = shallowRef<Fact[]>([])
  const total = ref(0)
  const state = ref<'idle' | 'loading' | 'ready' | 'error'>('idle')

  async function load() {
    if (state.value === 'loading' || state.value === 'ready') return
    state.value = 'loading'
    if (!(await session.ensure())) {
      if (session.state.value === 'failed') state.value = 'error'
      return
    }
    try {
      const found: Fact[] = []
      for (let page = 1; page <= MAX_PAGES; page++) {
        const answer = await $fetch<Page<Fact>>(`/api/manager/knowledge/systems/${segment(system())}/facts`, { query: { host: record(), limit: PAGE, page }, signal: AbortSignal.timeout(READ_MS) })
        found.push(...answer.items)
        total.value = answer.total
        if (page * PAGE >= answer.total) break
      }
      facts.value = found
      state.value = 'ready'
    } catch (error) {
      if (statusOf(error) === 401) session.expired()
      else state.value = 'error'
    }
  }

  return { facts, total, state, load }
}
