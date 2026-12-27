<script setup lang="ts">
// The login screen: the server address and "Log in", which opens the window's login view with the server's own page.
// The field is validated after the user leaves it (an address that cannot be one) and on submit (empty); typing clears
// the error; a failed submit puts
// the keyboard on the field. The submit button is never disabled to block validation (forms/forms). Under the form is
// the way into the settings: a user who chose the server mode and has no server changes the work mode there.
//
// The login runs through the PartnerIT core in use, which is named here when it is a remote core or one of several.
// While the login window is open the form says so, and offers Cancel and "Show the login window" (it may be hidden
// behind this one). The code of the request (`login_code`) stands there large, under the name the server's page gives it:
// the person compares the two before a password is typed, so a login another program started is seen (job-8vg.32). The
// field cannot change meanwhile. How the last login ended, or why the person is here (a logout,
// a revocation, a core that needs a new login), is said above or under the form in words, never as a code.
//
// Single sign-on: while the window signs the core in through another linked core, the screen says so (a status, the
// form stays usable: a login started here stops it); when it failed, why, as a warning above the form.
//
// The link to the core in use broke and the window links it again by itself (`app_state.core` `failed` with
// `reconnect`): a warning above the form says so in the words of the workspace's band (CoreLinkBand.vue), that the
// login waits for the link, and counts down to the next try; "Link now" ends the pause. Its start is announced once;
// the countdown is not a live region. What ssh says meanwhile (a security key waiting for a touch) is a line of it.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, coresApi, type CoreRow } from '../api'
import { ui } from '../panels'
import { activeCore, coreErrorText, coreLabel, cores, delegationShown, delegationText, namedText } from '../cores'
import { twinsOf } from '../core-twins'
import { useNextTry } from '../link'
import { logoutAgain, stillLoggedIn, tryLogoutAgain } from '../logout-again'
import { announce } from '../notify'
import SshLinkNotice from './SshLinkNotice.vue'
import { app } from '../state'
import { errorText } from '../text'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import BrandLockup from './ui/BrandLockup.vue'
import LoadingState from './ui/LoadingState.vue'

const { t, te } = useI18n()
const state = computed(() => app.state!)
const address = ref(app.state?.server.url ?? '')
const problem = ref<string | null>(null)
const fieldError = ref<string | null>(null)
const field = ref<HTMLInputElement | null>(null)

// The address in force changes (another start, the environment): show it, unless the user is typing.
watch(
  () => state.value.server.url,
  (url) => {
    if (url !== null) address.value = url
  },
)

// The core the login goes through, named when it is not plainly "this computer": a remote core, or one of several.
const core = computed(() => activeCore())
const coreName = computed(() => coreLabel(t, core.value))
const showCore = computed(() => Boolean(core.value && (core.value.transport !== 'local' || (cores.view?.cores.length ?? 0) > 1)))

// The link to the core is down and being linked again: the band's words, naming the core unless it is this computer's.
const { retry, nextTry } = useNextTry(t)
const linkText = (key: string) => (core.value && core.value.transport !== 'local' ? t(`coreLink.${key}`, { core: coreName.value }) : t(`coreLink.${key}Local`))
const linking = ref(false)
const linkProblem = ref<string | null>(null)
watch(
  () => Boolean(retry.value),
  (down, was) => {
    if (down && !was) announce(linkText('down.announce'))
    if (!down) linkProblem.value = null
  },
  { immediate: true },
)
async function linkNow(): Promise<void> {
  if (linking.value) return
  linkProblem.value = null
  linking.value = true
  try {
    await coresApi.retryLink()
  } catch (e) {
    linkProblem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    linking.value = false
  }
}

// The single sign-on of this core through another one, while it runs or when it failed (signed in, the screen goes).
const sso = computed(() => {
  const d = delegationShown()
  return d && d.state !== 'signed_in' ? d : null
})

// The sign-on stopped because another entry of the list leads to the same core: that entry can be used at once, and this one is
// removed in the list of cores, where the question about it stands.
const twin = computed(() => (sso.value?.state === 'failed' && sso.value.code === 'sso_device_of_another_core' && core.value ? (twinsOf(cores.view?.cores ?? [], core.value)[0] ?? null) : null))
const using = ref(false)
async function useTwin(row: CoreRow): Promise<void> {
  if (using.value) return
  problem.value = null
  using.value = true
  try {
    await coresApi.activate(row.id)
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    using.value = false
  }
}
function openCores(): void {
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
}

// The last logout did not reach these cores: they are named, and the logout can be tried again from here.
const leftNames = computed(() => stillLoggedIn.value.map((r) => coreLabel(t, r)).join(', '))
async function logOutThere(): Promise<void> {
  problem.value = null
  if (await tryLogoutAgain()) announce(t('login.left.done'))
  else if (logoutAgain.error) problem.value = errorText(t, te, asApiError(logoutAgain.error))
}

// A notice this page does not know yet is left out rather than shown as its key.
const noticeText = computed(() => {
  const code = state.value.notice
  if (!code || !te(`login.notice.${code}`)) return null
  return code === 'core_needs_login' ? namedText(t, 'login.notice.core_needs_login', core.value) : t(`login.notice.${code}`)
})
// A code this page does not know yet still gets words, not its key.
const errorTextLogin = computed(() => {
  const code = state.value.login_error
  if (!code) return null
  return te(`login.error.${code}`) ? t(`login.error.${code}`) : t('login.error.unavailable')
})
const serverError = computed(() => {
  const code = state.value.server.error
  return code ? errorText(t, te, { code }) : null
})

/** What the page can tell before the server does; the window checks the address again. */
function check(value: string, submitting: boolean): string | null {
  const v = value.trim()
  if (!v) return submitting ? t('errors.server_url_empty') : null
  try {
    new URL(v)
    return null
  } catch {
    return t('errors.server_url_invalid')
  }
}

function onBlur(): void {
  if (state.value.server.editable) fieldError.value = check(address.value, false)
}

function onInput(): void {
  fieldError.value = null
}

async function submit() {
  problem.value = null
  const s = state.value.server
  if (s.editable) {
    fieldError.value = check(address.value, true)
    if (fieldError.value) {
      field.value?.focus()
      return
    }
  }
  try {
    if (s.editable && address.value.trim() !== (s.url ?? '')) await api.serverUrlSet(address.value)
    await api.loginStart()
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
  }
}

// The button that had the keyboard goes when the wait begins or ends: the keyboard moves to the one in its place,
// unless it is somewhere else already.
watch(
  () => state.value.login_waiting,
  async (waiting) => {
    await nextTick()
    const lost = !document.activeElement || document.activeElement === document.body
    if (lost) document.querySelector<HTMLElement>(waiting ? '[data-testid=login-show]' : '[data-testid=login-button]')?.focus()
  },
)

function cancel() {
  void api.loginCancel().catch(() => {})
}

// Log in again while the view is open brings that view to the front (login_view.rs): the way back to a login window
// hidden behind this one.
function showView() {
  problem.value = null
  void api.loginStart().catch((e) => (problem.value = errorText(t, te, asApiError(e))))
}
</script>

<template>
  <main class="center-screen login" data-testid="login-screen">
    <div class="center-column">
      <header class="login-head">
        <h1 class="brand-heading"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></h1>
      </header>
      <p class="muted">{{ t('login.intro') }}</p>
      <p v-if="showCore" class="login-core" data-testid="login-core" :data-core="core!.id">
        <Icon name="server" /><span>{{ namedText(t, 'login.throughCore', core) }}</span>
      </p>
      <section v-if="retry" class="message login-link" data-tone="warning" aria-labelledby="login-link-title" data-testid="login-link-down" :data-attempt="retry.attempt" :data-busy="linking">
        <Icon name="refresh" />
        <div class="stack">
          <p><strong id="login-link-title">{{ linkText('down.title') }}</strong> {{ t('login.linkDown') }}</p>
          <p class="muted" data-testid="login-link-next">{{ nextTry }}</p>
          <p v-if="linkProblem" data-testid="login-link-problem">{{ linkProblem }}</p>
          <SshLinkNotice plain />
          <div class="actions">
            <button type="button" class="btn" :aria-disabled="linking" data-testid="login-link-now" @click="linkNow()">
              <progress v-if="linking" class="spinner" aria-hidden="true"></progress>
              <Icon v-else name="refresh" />
              {{ t('coreLink.down.linkNow') }}
            </button>
          </div>
        </div>
      </section>
      <div v-if="sso?.state === 'signing_in'" class="login-sso" role="status" data-testid="login-sso" data-state="signing_in">
        <LoadingState :label="delegationText(t, te, sso)" />
        <span>{{ delegationText(t, te, sso) }}</span>
      </div>
      <div v-else-if="sso" class="message" data-tone="warning" data-testid="login-sso" :data-state="sso.state" :data-code="sso.code ?? undefined">
        <Icon name="alert" />
        <div class="stack">
          <p>{{ delegationText(t, te, sso) }}</p>
          <div v-if="twin" class="actions">
            <button type="button" class="btn" :aria-disabled="using" data-testid="login-use-twin" :data-core="twin.id" @click="useTwin(twin)"><Icon name="play" />{{ namedText(t, 'cores.twin.use', twin, 'name') }}</button>
            <button type="button" class="btn" aria-haspopup="dialog" data-testid="login-show-cores" @click="openCores()">{{ t('cores.twin.list') }}</button>
          </div>
        </div>
      </div>
      <div v-if="stillLoggedIn.length" class="message" data-tone="warning" data-testid="login-notice" :data-code="state.notice" :data-left="stillLoggedIn.length">
        <Icon name="alert" />
        <div class="stack">
          <p role="status">{{ t(`login.left.${logoutAgain.failed ? 'failed' : 'text'}.${stillLoggedIn.length === 1 ? 'one' : 'many'}`, { names: leftNames }) }}</p>
          <div class="actions">
            <button type="button" class="btn" :aria-disabled="logoutAgain.busy" data-testid="login-logout-again" @click="logOutThere()">
              <progress v-if="logoutAgain.busy" class="spinner" aria-hidden="true"></progress>
              <Icon v-else name="logOut" />
              {{ t(logoutAgain.busy ? 'login.left.busy' : 'login.left.again') }}
            </button>
          </div>
        </div>
      </div>
      <p v-else-if="noticeText" class="message" data-tone="info" data-testid="login-notice" :data-code="state.notice">
        <Icon name="info" />{{ noticeText }}
      </p>
      <form class="login-form" novalidate @submit.prevent="submit">
        <FormField
          id="server-url"
          :label="t('login.server')"
          :hint="state.server.source === 'environment' ? null : t('login.serverHint')"
          :error="fieldError"
        >
          <template #default="{ describedby, invalid }">
            <input
              id="server-url"
              ref="field"
              v-model="address"
              name="server-url"
              type="url"
              class="input mono"
              data-testid="server-input"
              inputmode="url"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              autocomplete="url"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              :readonly="!state.server.editable"
              :disabled="state.login_waiting"
              @blur="onBlur"
              @input="onInput"
            />
          </template>
        </FormField>
        <p v-if="state.server.source === 'environment'" class="field-hint" data-testid="server-from-environment">
          {{ t('login.serverFromEnvironment') }}
        </p>
        <p v-if="serverError" class="message" data-tone="danger" data-testid="server-error"><Icon name="alert" />{{ serverError }}</p>
        <div v-if="state.login_waiting" class="login-waiting" role="status">
          <LoadingState :label="t('login.waiting')" />
          <div class="login-waiting-text">
            <p data-testid="login-waiting">{{ t('login.waiting') }}</p>
            <template v-if="state.login_code">
              <p class="login-code"><span>{{ t('login.requestCode') }}</span> <code dir="ltr" data-testid="login-code">{{ state.login_code }}</code></p>
              <p data-testid="login-code-hint">{{ t('login.requestCodeHint') }}</p>
            </template>
            <p class="field-hint">{{ t('login.waitingHint') }}</p>
          </div>
        </div>
        <div class="actions">
          <button v-if="!state.login_waiting" type="submit" class="btn btn-primary" data-testid="login-button">{{ t('login.submit') }}</button>
          <template v-else>
            <button type="button" class="btn" data-testid="login-cancel" @click="cancel">{{ t('login.cancel') }}</button>
            <button type="button" class="btn btn-primary" data-testid="login-show" @click="showView">{{ t('login.showView') }}</button>
          </template>
        </div>
      </form>
      <p v-if="!state.login_waiting && errorTextLogin" class="message" data-tone="danger" role="alert" data-testid="login-error" :data-code="state.login_error">
        <Icon name="alert" />{{ errorTextLogin }}
      </p>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="login-problem"><Icon name="alert" />{{ problem }}</p>
      <p v-if="!state.persistent_store" class="field-hint" data-testid="store-memory">{{ t('login.storeMemory') }}</p>
      <div class="login-foot">
        <p v-if="state.work_mode.editable" class="field-hint">{{ t('login.standaloneHint') }}</p>
        <button type="button" class="btn btn-quiet btn-sm" data-testid="settings-entry" aria-haspopup="dialog" @click="ui.settingsOpen = true">
          <Icon name="sliders" />{{ t('settings.entry') }}
        </button>
      </div>
    </div>
  </main>
</template>
