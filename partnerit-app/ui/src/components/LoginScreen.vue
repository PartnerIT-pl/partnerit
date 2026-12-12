<script setup lang="ts">
// The login screen: the server address and "Log in", which opens the window's login view with the server's own page.
// The field is validated after the user leaves it (an address that cannot be one) and on submit (empty); typing clears
// the error; a failed submit puts
// the keyboard on the field. The submit button is never disabled to block validation (forms/forms). Under the form is
// the way into the settings: a user who chose the server mode and has no server changes the work mode there.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError } from '../api'
import { ui } from '../panels'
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

const noticeText = computed(() => (state.value.notice ? t(`login.notice.${state.value.notice}`) : null))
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

function cancel() {
  void api.loginCancel().catch(() => {})
}
</script>

<template>
  <main class="center-screen login" data-testid="login-screen">
    <div class="center-column">
      <header class="login-head">
        <h1 class="brand-heading"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></h1>
      </header>
      <p class="muted">{{ t('login.intro') }}</p>
      <p v-if="noticeText" class="message" data-tone="info" data-testid="login-notice" :data-code="state.notice">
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
        <div class="actions">
          <button v-if="!state.login_waiting" type="submit" class="btn btn-primary" data-testid="login-button">{{ t('login.submit') }}</button>
          <button v-else type="button" class="btn" data-testid="login-cancel" @click="cancel">{{ t('login.cancel') }}</button>
        </div>
      </form>
      <div v-if="state.login_waiting" class="login-waiting" role="status">
        <LoadingState :label="t('login.waiting')" />
        <p data-testid="login-waiting">{{ t('login.waiting') }}</p>
      </div>
      <p v-else-if="errorTextLogin" class="message" data-tone="danger" role="alert" data-testid="login-error" :data-code="state.login_error">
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
