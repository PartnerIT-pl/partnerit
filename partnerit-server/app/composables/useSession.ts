// The signed-in visitor as the server describes them (GET /api/me), asked once per page load, in the browser only.
// The pages use it to draw the navigation a role can use; they never decide access with it: every view asks its own
// endpoint and shows the server's refusal. Nothing of the session is kept by the page beyond this object in memory.

export interface Me {
  id: string
  email: string
  name: string
  roles: string[]
  twoFactorEnabled: boolean
  /** The stored language of the server's pages: "pl", "en" or "auto" (follow the browser). */
  language: LanguageChoice
  /** The language this browser's Accept-Language gives: what "auto" means for this person now. */
  browserLocale: AppLocale
}

export type SessionState = 'unknown' | 'signed-in' | 'leaving' | 'failed'

let pending: Promise<Me | null> | null = null

/** How long a sign-out waits for the server: a connection that hangs would otherwise keep the button busy for minutes. */
const SIGN_OUT_MS = 10_000

export function useSession() {
  const me = useState<Me | null>('session-me', () => null)
  const state = useState<SessionState>('session-state', () => 'unknown')
  const router = useRouter()

  /**
   * The visitor, or null when this page is about to leave: to the sign-in page without a session, to the setup page
   * while the second factor is not enrolled (every view would be refused until then).
   */
  async function ensure(): Promise<Me | null> {
    if (import.meta.server) return null
    if (state.value === 'signed-in') return me.value
    if (state.value === 'leaving') return null
    pending ??= (async () => {
      try {
        const value = await $fetch<Me>('/api/me', { signal: AbortSignal.timeout(READ_MS) })
        if (!value.twoFactorEnabled) {
          state.value = 'leaving'
          await router.replace('/setup')
          return null
        }
        me.value = value
        state.value = 'signed-in'
        return value
      } catch (error) {
        if (statusOf(error) === 401) {
          expired()
          return null
        }
        state.value = 'failed'
        return null
      } finally {
        pending = null
      }
    })()
    return pending
  }

  /** The session ended (the server answered 401): leave for the sign-in page. */
  function expired() {
    me.value = null
    state.value = 'leaving'
    void router.replace('/login')
  }

  async function retry() {
    state.value = 'unknown'
    return ensure()
  }

  /**
   * Ends the session. False when the server did not confirm it, or not in time: the session may still be valid, so the visitor
   * stays on the page they are on, and the caller says so. A 401 means there is no session any more.
   */
  async function signOut(): Promise<boolean> {
    const answer = await fetch('/api/auth/sign-out', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(SIGN_OUT_MS),
    }).catch(() => null)
    if (!answer || (!answer.ok && answer.status !== 401)) return false
    me.value = null
    state.value = 'leaving'
    window.location.href = '/login'
    return true
  }

  /** A page that needs no session (sign-in, setup) was opened: forget what an earlier view learned. */
  function forget() {
    me.value = null
    state.value = 'unknown'
  }

  const hasRole = (...roles: string[]) => Boolean(me.value && roles.some((role) => me.value!.roles.includes(role)))

  /** Whether the lists hold what everybody uploaded (an administrator, a manager), or the visitor's own part. */
  const everybody = computed(() => !me.value || hasRole('admin', 'manager'))

  return { me, state, everybody, ensure, expired, retry, signOut, forget, hasRole }
}

/** The HTTP status of a failed `$fetch`, or 0 when the server did not answer. */
export function statusOf(error: unknown): number {
  const e = error as { statusCode?: number; status?: number; response?: { status?: number } }
  return e?.statusCode ?? e?.status ?? e?.response?.status ?? 0
}
