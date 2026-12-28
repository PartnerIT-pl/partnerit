// The sign-in of a remote desktop as the two Connect dialogs hold it (RdpSignInFields.vue): what was chosen and typed, what is
// wrong with it, what goes to `user_rdp_open`, and the change to the other way when the server takes only that one.
import { nextTick, ref } from 'vue'
import type { ComposerTranslation } from 'vue-i18n'
import { deviceFrom, isEntraAccount, type SignInWay } from './entra-rules'

export function useRdpSignIn(t: ComposerTranslation, from?: { signIn?: SignInWay; device?: string }) {
  const way = ref<SignInWay>(from?.signIn ?? 'password')
  const device = ref(from?.device ?? '')

  function check(account: string, address: string): { account?: string; device?: string } {
    if (way.value === 'password') return account.trim() ? {} : { account: t('connect.dialog.accountNeeded') }
    const e: { account?: string; device?: string } = {}
    if (!isEntraAccount(account)) e.account = t('rdp.signIn.accountInvalid')
    // An address that is missing is said at its own field.
    if (device.value.trim() ? !deviceFrom(device.value) : address.trim() && !deviceFrom(address)) e.device = t('rdp.signIn.deviceInvalid')
    return e
  }

  const args = (domain: string): { domain: string | null } | { entra: true; deviceName?: string } =>
    way.value === 'password' ? { domain: domain.trim() || null } : { entra: true, ...(device.value.trim() ? { deviceName: device.value.trim() } : {}) }

  /** Goes on with the other way, the fields kept: the keyboard goes to the first one that needs a change, else to Connect. */
  function change(to: SignInWay, account: string, address: string): void {
    way.value = to
    const wrong = check(account, address)
    const next = wrong.account ? 'connect-account' : wrong.device ? 'connect-device' : 'connect-ok'
    void nextTick(() => {
      const el = document.querySelector<HTMLElement>(`[data-testid=${next}]`)
      el?.focus()
      el?.scrollIntoView({ block: 'nearest' })
    })
  }
  return { way, device, check, args, change }
}
