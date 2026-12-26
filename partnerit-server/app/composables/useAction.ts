// One change sent to the server from a page of the administration (a new user, new roles, a revoked device, a saved
// setting). The outcome is either the server's answer or a failure the page shows next to the control: the server
// refused the role (403), the record is gone (404), it did not accept a value (400, with its own short message), it
// reported an error, or it did not answer (none within the limit below). After the last two the change may still have been made,
// and the page says so. A 401 means the session ended: the page leaves for the sign-in page. Nothing is retried by itself.

import type { ServerRefusal } from '~/utils/server-answer'

export interface ActionFailure {
  /** What happened; the catalogue group `action` has the sentence for each. */
  kind: 'refused' | 'missing' | 'invalid' | 'failed' | 'unanswered'
  /** The server's refusal of a value it did not accept: its code and short English message (components/ServerAnswer.vue shows them); null when there was none. */
  detail: ServerRefusal | null
}

/** How long a change waits for its answer: a connection that hangs would otherwise keep the button busy for good. */
export const CHANGE_MS = 2 * 60_000
/** Deleting an account waits longer: the server folds the records it owned again before it answers, which grows with what was uploaded. */
export const DELETION_MS = 10 * 60_000

export function useAction() {
  const { t } = useI18n()
  const session = useSession()
  const { announce, alert } = useAnnounce()
  const busy = ref(false)
  const failure = ref<ActionFailure | null>(null)

  /** Sends the change; `done` is what a screen reader hears when the server accepted it. Null when it failed. */
  async function send<T>(method: 'POST' | 'PUT' | 'DELETE', path: string, body?: Record<string, unknown>, done?: string): Promise<T | null> {
    if (busy.value) return null
    busy.value = true
    failure.value = null
    try {
      const answer = await $fetch<T>(path, { method, body: method === 'DELETE' ? undefined : (body ?? {}), signal: AbortSignal.timeout(method === 'DELETE' ? DELETION_MS : CHANGE_MS) })
      if (done) announce(done)
      return answer
    } catch (error) {
      const status = statusOf(error)
      if (status === 401) {
        session.expired()
        return null
      }
      failure.value = {
        kind: status === 403 ? 'refused' : status === 404 ? 'missing' : status === 400 || status === 422 ? 'invalid' : status === 0 ? 'unanswered' : 'failed',
        detail: status === 400 || status === 422 ? refusalOfError(error) : null,
      }
      // A screen reader hears the server's reason too, in the visitor's language when the catalogue knows it.
      const answer = serverAnswer(failure.value.detail)
      if (failure.value.kind !== 'invalid') alert(t(`action.${failure.value.kind}`))
      else if (!answer) alert(t('action.invalidPlain'))
      else alert(`${t('action.invalid')} ${answer.key ? t(answer.key, answer.params) : answer.text}`)
      return null
    } finally {
      busy.value = false
    }
  }

  return { busy, failure, send, clear: () => (failure.value = null) }
}
