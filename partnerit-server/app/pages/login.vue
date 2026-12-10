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
const oauthQuery = () => (import.meta.client ? window.location.search.slice(1) : '')

// While the desktop application waits for an authorization, show which device asks (taken from the signed query, so
// the page cannot be asked about arbitrary devices). The server renders it, so it is in the page as delivered.
const route = useRoute()
const pending = String(route.fullPath.split('?')[1] ?? '')
const { data: asking } = pending
  ? await useFetch<{ name: string; registeredAt: string; enrolled: boolean }>('/api/device-info', { query: { oauth_query: pending }, key: 'device-info' })
  : { data: ref(null) }
const registeredAt = computed(() => (asking.value ? asking.value.registeredAt.slice(0, 16).replace('T', ' ') + ' UTC' : ''))

// A view of the signed-in area may have left what it knew about the session in memory; this page starts without it.
onMounted(() => useSession().forget())

async function post(path: string, body: Record<string, unknown>) {
  const query = oauthQuery()
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(query ? { ...body, oauth_query: query } : body),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const refusal = authRefusal(res, data, 'login.failed')
    throw new AuthError(t(refusal.key, refusal.params), refusal.code)
  }
  return data
}

function next(data: { url?: string; twoFactorRedirect?: boolean }) {
  if (data.url) window.location.href = data.url
  else window.location.href = '/admin'
}

async function submitPassword() {
  if (busy.value) return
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
    } else if (oauthQuery()) next(data)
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
  if (busy.value) return
  error.value = ''
  busy.value = true
  try {
    next(await post('/api/auth/two-factor/verify-totp', { code: code.value.replace(/\s+/g, '') }))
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
    <p>{{ asking.enrolled ? t('login.deviceKnown') : t('login.deviceNew') }}</p>
  </section>
  <p v-else class="muted">{{ t('login.forBrowser') }}</p>

  <p class="step" data-step>{{ stage === 'password' ? t('login.stepPassword') : t('login.stepCode') }}</p>

  <!-- Always in the page, so that a message put into it is announced. -->
  <div class="form-alert" role="alert">
    <p v-if="error" class="notice notice-danger" data-error><AppIcon name="alert" /><span>{{ error }}</span></p>
  </div>

  <form v-if="stage === 'password'" class="form form-large" method="post" data-form="password" @submit.prevent="submitPassword">
    <div class="field">
      <label for="login-email">{{ t('login.email') }}</label>
      <input id="login-email" v-model="email" class="input" name="email" type="email" autocomplete="username" autocapitalize="none" spellcheck="false" required />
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
