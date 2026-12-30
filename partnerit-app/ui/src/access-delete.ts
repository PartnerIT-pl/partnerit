// Deleting a retired way in for good: `kb_access_delete` of the core, for a host (AccessList.vue) and for the panels of a cluster
// or an account (TargetWebPages.vue). Retiring is the first step and can be taken back; this one cannot, so it is offered only on
// a retired entry and asks once, in the row (AccessDeleteAsk.vue).
import { ref } from 'vue'
import { accessApi, type AccessEntry } from './access'
import { asApiError, type ApiError } from './api'

/** The entry is not what the row says: it came back, or somebody deleted it. The question is over and the list is read again. */
const STALE = new Set(['kb_access_not_retired', 'kb_access_unknown_entry'])

export function wayDeletion(recordId: () => string, core: string | null, reread: () => Promise<unknown>) {
  /** The entry that is asked about, by the key of its row. */
  const asking = ref<string | null>(null)
  /** Why the last press deleted nothing, while the question stands. */
  const failed = ref<ApiError | null>(null)
  function ask(key: string | null): void {
    asking.value = key
    failed.value = null
  }
  /** Whether it is gone. Throws when the list was out of date, which the list says itself. */
  async function remove(e: AccessEntry): Promise<boolean> {
    failed.value = null
    try {
      await accessApi.remove(recordId(), e.protocol, e.id, core)
    } catch (x) {
      const err = asApiError(x)
      if (!STALE.has(err.code)) {
        failed.value = err
        return false
      }
      await reread()
      ask(null)
      throw x
    }
    await reread()
    ask(null)
    return true
  }
  return { asking, failed, ask, remove }
}
