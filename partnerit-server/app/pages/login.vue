<script setup lang="ts">
// Login page: password, then TOTP code. When the page was opened by the desktop application, the signed OAuth query from
// the URL is attached to every request, so after sign-in the provider resumes the authorization and returns the address
// with the code. Without that query the page signs the visitor in to the pages of this server.
//
// Nothing typed here is logged or stored by the page: the values live in memory until the request is made, and the
// password is dropped as soon as the server has accepted it. The forms post, so even without the script a submit
// could not put a password into the address.
definePageMeta({ layout: 'bare' })
const { t } = useI18n()
useHead({ title: () => t('login.title') })
const email = ref('')
const password = ref('')
const code = ref('')
const stage = ref<'password' | 'totp'>('password')
const error = ref('')
/** The step between the password and the code has run out: the only way on is to start again. */
const expired = ref(false)
const busy = ref(false)
const shown = ref(false)
const passwordField = ref<HTMLInputElement | null>(null)
const codeField = ref<HTMLInputElement | null>(null)
const againButton = ref<HTMLButtonElement | null>(null)
const emailField = ref<HTMLInputElement | null>(null)
const toPages = ref<HTMLAnchorElement | null>(null)

// While the desktop application waits for an authorization, show which device asks (taken from the signed query, so
// the page cannot be asked about arbitrary devices). The server renders it, so it is in the page as delivered. The query is
// read once, here: what the notice names is what the form sends, and without a named device the form is not there.
const oauthQuery = queryOf(useRoute().fullPath)
const { data: asking, error: unnamed, refresh } = oauthQuery
  ? await useFetch<{ name: string; registeredAt: string; enrolled: boolean; code?: string | null }>('/api/device-info', { query: { oauth_query: oauthQuery }, key: 'device-info', timeout: 10_000 })
  : { data: ref(null), error: ref(null), refresh: async () => {} }
/** The query names no device: `link` when the server refused it, `server` when the server did not say. */
const blocked = computed(() => (!oauthQuery || asking.value ? null : [400, 404].includes(statusOf(unnamed.value)) ? 'link' : 'server'))
/** The time is one word: a line never breaks inside a date. */
const registeredAt = computed(() => (asking.value ? asking.value.registeredAt.slice(0, 16).replaceAll('-', '\u2011').replace('T', '\u00a0') + '\u00a0UTC' : ''))

// A view of the signed-in area may have left what it knew about the session in memory; this page starts without it.
onMounted(() => useSession().forget())

const post = (path: string, body: Record<string, unknown>) => authPost(path, oauthQuery ? { ...body, oauth_query: oauthQuery } : body, 'login.failed', t)

function next(data: { url?: string; twoFactorRedirect?: boolean }) {
  if (data.url) window.location.href = data.url
  else window.location.href = '/admin'
}

/** Asks again which device waits; the form comes back with the answer. A failure is said beside the button, which keeps the focus. */
async function askAgain() {
  if (busy.value) return
  error.value = ''
  busy.value = true
  await refresh()
  busy.value = false
  if (blocked.value === 'server') error.value = t('login.askFailedAgain')
  await nextTick()
  // The button is gone in both other cases: the form is back, or the server refused the link.
  ;(emailField.value ?? toPages.value)?.focus()
}

async function submitPassword() {
  if (busy.value || blocked.value) return
  error.value = ''
  busy.value = true
  try {
    const data = await post('/api/auth/sign-in/email', { email: email.value, password: password.value })
    if (data.twoFactorRedirect) {
      password.value = ''
      shown.value = false
      stage.value = 'totp'
      await nextTick()
      codeField.value?.focus()
    } else if (oauthQuery) next(data)
    else window.location.href = '/setup'
  } catch (e) {
    error.value = (e as Error).message
    passwordField.value?.focus()
    passwordField.value?.select()
  } finally {
    busy.value = false
  }
}

async function submitCode() {
  if (busy.value || blocked.value) return
  error.value = ''
  busy.value = true
  try {
    const data = await post('/api/auth/two-factor/verify-totp', { code: code.value.replace(/\s+/g, '') })
    // The code of an earlier attempt whose answer did not arrive was accepted: there is a session, and the address that leads
    // back to the application was in that answer. A new sign-in gives another one.
    if (oauthQuery && !data.url) throw new AuthError(t('login.stepExpired'), STEP_EXPIRED)
    next(data)
  } catch (e) {
    error.value = (e as Error).message
    expired.value = (e as AuthError).code === STEP_EXPIRED
    if (expired.value) {
      await nextTick()
      againButton.value?.focus()
    } else {
      codeField.value?.focus()
      codeField.value?.select()
    }
  } finally {
    busy.value = false
  }
}

/** Back to the password: nothing is sent; the next sign-in starts a new step on the server. */
async function startAgain() {
  code.value = ''
  error.value = ''
  expired.value = false
  stage.value = 'password'
  await nextTick()
  passwordField.value?.focus()
}
</script>

<template>
  <h1>{{ t('login.title') }}</h1>

  <section v-if="asking" class="notice notice-info" aria-labelledby="device-asks" data-device-notice>
    <AppIcon name="device" />
    <h2 id="device-asks" class="notice-title">{{ t('login.deviceTitle') }}</h2>
    <p>{{ t('login.deviceAsks', { name: asking.name, when: registeredAt }) }}</p>
    <template v-if="asking.code">
      <p class="login-code"><span>{{ t('login.requestCode') }}</span> <code dir="ltr" data-request-code>{{ asking.code }}</code></p>
      <p>{{ t('login.requestCodeHint') }}</p>
    </template>
    <p>{{ asking.enrolled ? t('login.deviceKnown') : t('login.deviceNew') }}</p>
  </section>
  <section v-else-if="blocked" class="notice notice-danger" aria-labelledby="login-blocked" :data-blocked="blocked">
    <AppIcon name="alert" />
    <h2 id="login-blocked" class="notice-title">{{ blocked === 'link' ? t('login.linkTitle') : t('state.error.title') }}</h2>
    <p>{{ blocked === 'link' ? t('login.linkText') : t('login.askFailed') }}</p>
    <template v-if="blocked === 'server'">
      <!-- Always in the page, so that a message put into it is announced. -->
      <div class="form-alert" role="alert"><p v-if="error" data-error>{{ error }}</p></div>
      <p><button type="button" class="button" data-action="ask-again" :aria-disabled="busy" @click="askAgain">{{ busy ? t('login.asking') : t('common.retry') }}</button></p>
    </template>
    <!-- A new page load: the query of this one stays with it. -->
    <p v-else><a ref="toPages" href="/login">{{ t('login.toPages') }}</a></p>
  </section>
  <p v-else class="muted">{{ t('login.forBrowser') }}</p>

  <template v-if="!blocked">
    <p class="step" data-step>{{ stage === 'password' ? t('login.stepPassword') : t('login.stepCode') }}</p>

    <!-- Always in the page, so that a message put into it is announced. -->
    <div class="form-alert" role="alert">
      <p v-if="error" class="notice notice-danger" data-error><AppIcon name="alert" /><span>{{ error }}</span></p>
    </div>

    <form v-if="stage === 'password'" class="form form-large" method="post" data-form="password" @submit.prevent="submitPassword">
      <div class="field">
        <label for="login-email">{{ t('login.email') }}</label>
        <input id="login-email" ref="emailField" v-model="email" class="input" name="email" type="email" autocomplete="username" autocapitalize="none" spellcheck="false" required />
      </div>
      <div class="field">
        <label for="login-password">{{ t('login.password') }}</label>
        <div class="input-row">
          <input id="login-password" ref="passwordField" v-model="password" class="input" name="password" :type="shown ? 'text' : 'password'" autocomplete="current-password" autocapitalize="none" spellcheck="false" required />
          <button type="button" class="button button-icon" :aria-pressed="shown" :aria-label="t('login.showPassword')" :title="t('login.showPassword')" @click="shown = !shown"><AppIcon :name="shown ? 'eye-off' : 'eye'" /></button>
        </div>
      </div>
      <div class="button-row">
        <button type="submit" class="button button-primary" :aria-disabled="busy">{{ t('login.next') }}</button>
      </div>
    </form>

    <form v-else class="form form-large" method="post" data-form="code" @submit.prevent="submitCode">
      <!-- Once the step has expired a code cannot be accepted any more: the only way on is to start again. -->
      <div v-if="!expired" class="field">
        <label for="login-code">{{ t('login.code') }}</label>
        <input id="login-code" ref="codeField" v-model="code" class="input code-input" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" aria-describedby="login-code-hint" required />
        <span id="login-code-hint" class="field-hint">{{ t('login.codeHint') }}</span>
      </div>
      <div class="button-row">
        <button v-if="!expired" type="submit" class="button button-primary" :aria-disabled="busy">{{ t('login.signIn') }}</button>
        <button ref="againButton" type="button" class="button" :class="{ 'button-primary': expired }" data-action="start-again" @click="startAgain">{{ t('login.startAgain') }}</button>
      </div>
    </form>
  </template>
</template>
