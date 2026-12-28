// The Microsoft sign-in of an RDP question of the kind `entra` (src-tauri, job-eblc): whether it is under way for a question of
// this window's cores, in Microsoft's window or in the system browser (job-jbtm). Every window hears it, so a question that
// moves with its tab keeps its state. The page only starts and ends it, and hands in the address the person copied from the
// browser; what comes out of it goes from the window process to the core, never through here.
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import type { RdpEntraEvent } from './api'
import { itemKey } from './cores'
import { heard } from './services'

/** `open`: Microsoft's window is there; `browser`: the sign-in is in the system browser, and its last address has to be pasted;
 *  `finishing`: Microsoft has answered, and the connection is being finished. The two ways follow each other directly. */
export type EntraState = RdpEntraEvent['state']
const table = reactive(new Map<string, Exclude<EntraState, 'closed'>>())

export const entraState = (q: { core?: string; id: number }): EntraState => table.get(itemKey(q.core, q.id)) ?? 'closed'

const NOT_SENT_MS = 1500
const ending = new Map<string, number>()
let following = false
/** Called by the dialog of the RDP questions, in every page that has it. */
export function followEntra(): void {
  if (following) return
  following = true
  void listen<RdpEntraEvent>('rdp-entra', ({ payload: { core, id, state } }) => {
    const key = itemKey(core, id)
    window.clearTimeout(ending.get(key))
    ending.delete(key)
    // `closed` is the last state also of a sign-in that worked, and the question goes a moment later: until then the connection
    // is still being finished. A question that stays has not got its answer, and can be tried again.
    if (state !== 'closed') table.set(key, state)
    else if (table.get(key) === 'finishing') ending.set(key, window.setTimeout(() => table.delete(key), NOT_SENT_MS))
    else table.delete(key)
  })
  // A core that starts again counts its questions from the beginning.
  watch(
    () => heard.rdp.map((q) => itemKey(q.core, q.id)),
    (open) => {
      for (const key of [...table.keys()]) {
        if (open.includes(key)) continue
        window.clearTimeout(ending.get(key))
        ending.delete(key)
        table.delete(key)
      }
    },
  )
}
