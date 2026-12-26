// One read from the server's API, made in the browser after the page is shown, and read again whenever its address
// changes (a filter, a sort, a page). The outcome is a state the view draws: the data, or why there is none.
//
//   refused   the server answered 403: this role may not read the view (the pages never guess this themselves)
//   missing   404: no such record, or not among the records this visitor may read
//   invalid   400: the server did not accept a parameter; `detail` is its refusal (code, message, parameter), if it gave one
//   error     anything else, including no answer (none within READ_MS)
//
// A 401 means the session ended: the page leaves for the sign-in page.

import type { ServerRefusal } from '~/utils/server-answer'

/**
 * How long a read waits for the whole answer, a repeat by `$fetch` included: a connection that hangs would otherwise leave the
 * view loading for good. No read of the API is long work (every list is paged); the limit leaves a slow server a wide margin.
 */
export const READ_MS = 60_000

export type ApiState = 'loading' | 'ready' | 'refused' | 'missing' | 'invalid' | 'error'

export interface ApiRequest {
  path: string
  query?: Record<string, string | number | undefined>
}

export interface ApiOptions<T> {
  /** What a screen reader hears when the data arrived (for example the number of rows found). */
  announce?: (data: T) => string
}

export function useApi<T>(request: () => ApiRequest | null, options: ApiOptions<T> = {}) {
  const { t } = useI18n()
  const session = useSession()
  const { announce, alert } = useAnnounce()
  const data = shallowRef<T | null>(null)
  const state = ref<ApiState>('loading')
  const detail = shallowRef<ServerRefusal | null>(null)
  /** True while a read is under way, also when older data is still shown. */
  const busy = ref(false)
  let mounted = false
  let run = 0

  async function load() {
    const req = request()
    if (!req) return
    const mine = ++run
    busy.value = true
    if (data.value === null) state.value = 'loading'
    if (!(await session.ensure())) {
      // Leaving for the sign-in or the setup page, or the session could not be read at all.
      if (mine === run && session.state.value === 'failed') {
        state.value = 'error'
        busy.value = false
      }
      return
    }
    try {
      const query: Record<string, string | number> = {}
      for (const [name, value] of Object.entries(req.query ?? {})) if (value !== undefined && value !== '') query[name] = value
      const value = await $fetch<T>(req.path, { query, signal: AbortSignal.timeout(READ_MS) })
      if (mine !== run) return
      data.value = value
      state.value = 'ready'
      detail.value = null
      if (options.announce) announce(options.announce(value))
    } catch (error) {
      if (mine !== run) return
      const status = statusOf(error)
      if (status === 401) {
        session.expired()
        return
      }
      data.value = null
      state.value = status === 403 ? 'refused' : status === 404 ? 'missing' : status === 400 ? 'invalid' : 'error'
      detail.value = status === 400 ? refusalOfError(error) : null
      alert(t(`state.${state.value}.title`))
    } finally {
      if (mine === run) busy.value = false
    }
  }

  onMounted(() => {
    mounted = true
    void load()
  })
  watch(
    () => JSON.stringify(request()),
    () => {
      if (mounted) void load()
    },
  )

  return { data, state, detail, busy, reload: load }
}
