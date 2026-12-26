<script setup lang="ts">
// First-login setup. With an invitation link (?token=...&email=...) the user first chooses a password; then, or when a
// signed-in user has not enrolled TOTP yet, the page enrols TOTP and asks for the first code. The administrator never
// sees the password. At the end the browser session is closed, so the next login asks for password and TOTP again.
//
// Nothing typed here is logged or stored by the page; the forms post, so a submit without the script could not put a
// password into the address.
definePageMeta({ layout: 'bare' })
const { t } = useI18n()
useHead({ title: () => t('setup.title') })
const route = useRoute()
const token = String(route.query.token ?? '')
const email = ref(String(route.query.email ?? ''))
const password = ref('')
const repeat = ref('')
const code = ref('')
const secret = ref('')
const uri = ref('')
const error = ref('')
const busy = ref(false)
const shown = ref(false)
const stage = ref<'password' | 'enrol' | 'verify' | 'done'>(token ? 'password' : 'enrol')
const invited = Boolean(token)
/** Whoever comes here without an invitation has a password; after an answer that was lost it is not known. */
const passwordKnown = ref(true)
/** The server said that the invitation link no longer works. */
const linkDead = ref(false)
/** What the server said leads to the sign-in: the link was used, or the account has its second factor. */
const toSignIn = ref(false)
const codeField = ref<HTMLInputElement | null>(null)
const currentField = ref<HTMLInputElement | null>(null)
const doneTitle = ref<HTMLElement | null>(null)
/** The key as people type it: in groups of four. The copy button gives the key without the spaces. */
const grouped = computed(() => secret.value.replace(/(.{4})(?=.)/g, '$1 '))

onMounted(() => useSession().forget())

const call = (path: string, body: Record<string, unknown>) => authPost(path, body, 'setup.failed', t)
const codeOf = (error: unknown) => (error as AuthError).code

// A step the server did not answer may be done all the same: the invitation is then used, or the second factor is on. The next
// attempt finds that out instead of ending at a refusal the person can do nothing about.
let passwordSent = false
let codeSent = false
let verified = false

async function run(action: () => Promise<void>) {
  if (busy.value) return
  error.value = ''
  toSignIn.value = false
  busy.value = true
  try {
    await action()
  } catch (e) {
    error.value = (e as Error).message
    // An invitation that was used or has expired cannot be made to work by typing again: the form goes away.
    if (codeOf(e) === LINK_INVALID) linkDead.value = toSignIn.value = true
  } finally {
    busy.value = false
  }
}

const setPassword = () =>
  run(async () => {
    if (password.value !== repeat.value) throw new Error(t('setup.differ'))
    let earlier = false
    try {
      await call('/api/auth/reset-password', { token, newPassword: password.value })
    } catch (e) {
      earlier = passwordSent && codeOf(e) === LINK_INVALID
      if (codeOf(e) === NO_ANSWER) passwordSent = true
      if (!earlier) throw e
    }
    // The link has done its work. Loaded again, the page goes on with the second factor instead of offering the used link.
    window.history?.replaceState(window.history.state, '', email.value ? `/setup?email=${encodeURIComponent(email.value)}` : '/setup')
    try {
      await startEnrolment()
    } catch (e) {
      // The invitation is used, so the way on is the form that asks for the password that is set.
      stage.value = 'enrol'
      passwordKnown.value = !earlier
      await nextTick()
      currentField.value?.focus()
      throw earlier && codeOf(e) === WRONG_CREDENTIALS ? new Error(t('setup.linkUsed')) : e
    }
  })

async function startEnrolment() {
  const signedIn = await call('/api/auth/sign-in/email', { email: email.value, password: password.value })
  let data
  try {
    data = await call('/api/auth/two-factor/enable', { password: password.value })
  } catch (e) {
    // An account that already has its second factor is asked for a code instead of being signed in, so the enrolment
    // is refused. Say that, in place of the general message.
    if (signedIn.twoFactorRedirect) {
      toSignIn.value = true
      throw new Error(t('setup.already'))
    }
    throw e
  }
  uri.value = data.totpURI
  secret.value = new URL(data.totpURI).searchParams.get('secret') ?? ''
  shown.value = false
  stage.value = 'verify'
  await nextTick()
  codeField.value?.focus()
}

const enrol = () => run(startEnrolment)

async function confirmCode() {
  const send = () => call('/api/auth/two-factor/verify-totp', { code: code.value.replace(/\s+/g, '') })
  try {
    await send()
  } catch (e) {
    if (codeOf(e) === NO_ANSWER) codeSent = true
    // The server ends the session of the set-up when it accepts the code. An account that is now asked for a code has its second factor.
    if (!codeSent || codeOf(e) !== STEP_EXPIRED) throw e
    const signedIn = await call('/api/auth/sign-in/email', { email: email.value, password: password.value })
    if (!signedIn.twoFactorRedirect) await send()
  }
}

const verify = () =>
  run(async () => {
    try {
      if (!verified) await confirmCode()
      verified = true
    } catch (e) {
      codeField.value?.focus()
      codeField.value?.select()
      throw e
    }
    // The code is accepted once: a second attempt only ends the session.
    await call('/api/auth/sign-out', {}).catch(() => { throw new Error(t('setup.signOutFailed')) })
    password.value = ''
    repeat.value = ''
    secret.value = ''
    uri.value = ''
    stage.value = 'done'
    await nextTick()
    doneTitle.value?.focus()
  })
</script>

<template>
  <h1>{{ t('setup.title') }}</h1>

  <!-- With an invitation the setup has two steps; without one it is the second factor alone, and needs no count. -->
  <p v-if="invited && stage !== 'done' && !linkDead" class="step" data-step>{{ stage === 'password' ? t('setup.stepPassword') : t('setup.stepFactor') }}</p>

  <!-- Always in the page, so that a message put into it is announced. -->
  <div class="form-alert" role="alert">
    <p v-if="error" class="notice notice-danger" data-error><AppIcon name="alert" /><span>{{ error }}</span></p>
  </div>

  <p v-if="toSignIn" data-to-sign-in><NuxtLink to="/login">{{ t('setup.signInHere') }}</NuxtLink></p>

  <template v-if="linkDead" />

  <form v-else-if="stage === 'password'" class="form form-large" method="post" data-form="password" @submit.prevent="setPassword">
    <p>{{ t('setup.intro') }}</p>
    <!-- The account the password belongs to, so that a password manager saves the two together. -->
    <div v-if="email" class="field">
      <label for="setup-account">{{ t('login.email') }}</label>
      <input id="setup-account" class="input" name="email" type="email" autocomplete="username" :value="email" readonly />
    </div>
    <div class="field">
      <label for="setup-new">{{ t('setup.newPassword') }}</label>
      <div class="input-row">
        <input id="setup-new" v-model="password" class="input" name="new-password" :type="shown ? 'text' : 'password'" autocomplete="new-password" autocapitalize="none" spellcheck="false" minlength="12" required />
        <button type="button" class="button button-icon" :aria-pressed="shown" :aria-label="t('login.showPassword')" :title="t('login.showPassword')" @click="shown = !shown"><AppIcon :name="shown ? 'eye-off' : 'eye'" /></button>
      </div>
    </div>
    <div class="field">
      <label for="setup-repeat">{{ t('setup.repeatPassword') }}</label>
      <input id="setup-repeat" v-model="repeat" class="input" name="repeat-password" :type="shown ? 'text' : 'password'" autocomplete="new-password" autocapitalize="none" spellcheck="false" minlength="12" required />
    </div>
    <div class="button-row">
      <button type="submit" class="button button-primary" :aria-disabled="busy">{{ t('setup.setPassword') }}</button>
    </div>
    <p>{{ t('setup.usedBefore') }} <NuxtLink to="/login">{{ t('login.signIn') }}</NuxtLink></p>
  </form>

  <form v-else-if="stage === 'enrol'" class="form form-large" method="post" data-form="enrol" @submit.prevent="enrol">
    <p>{{ passwordKnown ? t('setup.passwordSet') : t('setup.enrolIntro') }}</p>
    <div class="field">
      <label for="setup-email">{{ t('login.email') }}</label>
      <input id="setup-email" v-model="email" class="input" name="email" type="email" autocomplete="username" autocapitalize="none" spellcheck="false" required />
    </div>
    <div class="field">
      <label for="setup-password">{{ t('setup.currentPassword') }}</label>
      <div class="input-row">
        <input id="setup-password" ref="currentField" v-model="password" class="input" name="password" :type="shown ? 'text' : 'password'" autocomplete="current-password" autocapitalize="none" spellcheck="false" required />
        <button type="button" class="button button-icon" :aria-pressed="shown" :aria-label="t('login.showPassword')" :title="t('login.showPassword')" @click="shown = !shown"><AppIcon :name="shown ? 'eye-off' : 'eye'" /></button>
      </div>
    </div>
    <div class="button-row">
      <button type="submit" class="button button-primary" :aria-disabled="busy">{{ t('setup.startEnrol') }}</button>
    </div>
    <p v-if="!toSignIn">{{ t('setup.finishedBefore') }} <NuxtLink to="/login">{{ t('login.signIn') }}</NuxtLink></p>
  </form>

  <form v-else-if="stage === 'verify'" class="form form-large" method="post" data-form="verify" @submit.prevent="verify">
    <p>{{ t('setup.enrolText') }}</p>
    <!-- The same key three ways: the code to scan, the key to type, the link that opens the application on this device. -->
    <div class="panel enrol">
      <QrCode :value="uri" :label="t('setup.qrLabel')" />
      <div class="facts enrol-key">
        <dl>
          <dt>{{ t('setup.secretLabel') }}</dt>
          <dd>
            <CopyValue :value="secret" :what="t('setup.keyWhat')"><span class="totp-key" data-totp-key>{{ grouped }}</span></CopyValue>
            <span class="field-hint">{{ t('setup.keyHint') }}</span>
          </dd>
        </dl>
        <p><a :href="uri">{{ t('setup.openApp') }}</a></p>
      </div>
    </div>
    <div class="field">
      <label for="setup-code">{{ t('login.code') }}</label>
      <input id="setup-code" ref="codeField" v-model="code" class="input code-input" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" aria-describedby="setup-code-hint" required />
      <span id="setup-code-hint" class="field-hint">{{ t('login.codeHint') }}</span>
    </div>
    <div class="button-row">
      <button type="submit" class="button button-primary" :aria-disabled="busy">{{ t('setup.confirm') }}</button>
    </div>
  </form>

  <section v-else class="notice notice-success" aria-labelledby="setup-done" data-done>
    <AppIcon name="check-circle" />
    <h2 id="setup-done" ref="doneTitle" class="notice-title" tabindex="-1">{{ t('setup.doneTitle') }}</h2>
    <p>{{ t('setup.doneText') }}</p>
    <p><NuxtLink to="/login">{{ t('setup.signInHere') }}</NuxtLink></p>
  </section>
</template>
