// The logout tried again on the cores it did not reach (logout-left.ts), from the login screen and from the list of cores:
// one attempt at a time, and both places say the same.
import { computed, reactive } from 'vue'
import { api, asApiError, coresApi } from './api'
import { cores } from './cores'
import { leftLoggedIn, logOutAgain } from './logout-left'
import { app } from './state'

export const logoutAgain = reactive({ busy: false, /** The last attempt reached not every core. */ failed: false, /** An error of the logout itself. */ error: null as unknown })

/** The cores that still have the login after an incomplete logout. */
export const stillLoggedIn = computed(() => (app.state?.screen === 'login' ? leftLoggedIn(app.state.notice, cores.view?.cores ?? []) : []))

/** Tries again; true when no core is left with the login. */
export async function tryLogoutAgain(): Promise<boolean> {
  if (logoutAgain.busy) return false
  Object.assign(logoutAgain, { busy: true, failed: false, error: null })
  try {
    const left = await logOutAgain({
      list: async () => (cores.view = await coresApi.list()).cores,
      link: (id) => coresApi.retryLink(id),
      logout: () => api.logout(),
    })
    logoutAgain.failed = left.length > 0
    return !left.length
  } catch (e) {
    logoutAgain.error = asApiError(e)
    return false
  } finally {
    logoutAgain.busy = false
  }
}
