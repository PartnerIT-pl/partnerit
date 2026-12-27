// The serial ports of a core's computer while a form shows them. An adapter that is plugged in or out raises no event
// (crates/services/src/console.rs), so the list is read again every few seconds, for as long as the form is there and the
// window can be seen.
import { onBeforeUnmount, reactive, watch } from 'vue'
import { api, asApiError, type ApiError, type SerialPorts } from './api'

const EVERY_MS = 2500

export interface PortList {
  /** The last list of the core asked for; null before it has answered. */
  view: SerialPorts | null
  problem: ApiError | null
}

/** `core`: whose computer; undefined: none is asked. */
export function useSerialPorts(core: () => string | null | undefined): PortList {
  const list = reactive<PortList>({ view: null, problem: null })
  let round = 0
  let timer = 0
  async function read(mine: number, of: string | null): Promise<void> {
    if (!document.hidden) {
      try {
        const view = await api.serialPorts(of)
        if (mine !== round) return
        list.view = view
        list.problem = null
      } catch (e) {
        if (mine !== round) return
        list.problem = asApiError(e)
      }
    }
    timer = window.setTimeout(() => void read(mine, of), EVERY_MS)
  }
  watch(
    core,
    (of) => {
      round++
      window.clearTimeout(timer)
      list.view = null
      list.problem = null
      if (of !== undefined) void read(round, of)
    },
    { immediate: true },
  )
  onBeforeUnmount(() => {
    round++
    window.clearTimeout(timer)
  })
  return list
}
