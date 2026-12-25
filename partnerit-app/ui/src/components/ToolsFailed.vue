<script setup lang="ts">
// The window's tools did not start (src-tauri/src/tools_status.rs): a band under the top bar of the workspace, in the
// inline message pattern (`.message`), that stays until the tools run. It says what does not work, why in plain
// words (the reason's code), and offers "Try again"; the English detail of the failure is secondary, folded in a
// disclosure (content-first-noise-reduction: rarely needed material in <details>). The band is not a dialog and takes
// no focus: the terminals keep the keyboard. It is announced once, assertively, when it appears (the work the user is
// about to do is refused), and a retry that still fails is announced politely. While the retry runs the button stays
// focusable and says so (aria-disabled, a spinner: ui-components/spinner); the state is then `starting`, and the
// band keeps the last reason.
import { computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { announce } from '../notify'
import { errorText } from '../text'
import { retryTools, tools, toolsFailure } from '../tools'
import Icon from './ui/Icon.vue'
import { vCard } from '../scroll-ends'

const { t, te } = useI18n()
const reason = computed(() => toolsFailure())
const reasonText = computed(() => {
  const key = `tools.reason.${reason.value?.code}`
  return t(te(key) ? key : 'tools.reason.other')
})
const retryError = computed(() => (tools.retryError ? errorText(t, te, tools.retryError) : null))

watch(
  () => reason.value?.code ?? null,
  (now, before) => {
    if (now && !before) announce(t('tools.failed.announce', { reason: reasonText.value }), 'assertive')
  },
  { immediate: true },
)

async function retry(): Promise<void> {
  if (tools.retrying) return
  await retryTools()
  if (tools.status?.state === 'failed') announce(t('tools.failed.stillFailing'))
  else if (tools.status?.state === 'ready') announce(t('tools.failed.started'))
}
</script>

<template>
  <section
    v-if="reason"
    v-card
    class="message tools-failed"
    data-tone="danger"
    aria-labelledby="tools-failed-title"
    data-testid="tools-failed"
    :data-code="reason.code"
    :data-busy="tools.retrying"
  >
    <Icon name="alert" />
    <div class="tools-failed-body">
      <!-- The heading runs into its first sentence, so the band stays a few lines high. -->
      <div class="tools-failed-lead">
        <h2 id="tools-failed-title" class="tools-failed-title">{{ t('tools.failed.title') }}</h2>
        {{ t('tools.failed.effect') }}
      </div>
      <p data-testid="tools-failed-reason"><strong>{{ t('tools.failed.why') }}</strong> {{ reasonText }}</p>
      <p v-if="retryError" class="tools-failed-retry-error" data-testid="tools-failed-retry-error">
        {{ t('tools.failed.retryFailed', { detail: retryError }) }}
      </p>
      <details class="tools-failed-details">
        <summary>{{ t('tools.failed.details') }}</summary>
        <code class="tools-failed-detail" data-testid="tools-failed-detail">{{ reason.detail }}</code>
      </details>
    </div>
    <div class="link-band-actions">
      <button
        type="button"
        class="btn tools-failed-retry"
        :aria-disabled="tools.retrying"
        data-testid="tools-retry"
        @click="retry()"
      >
        <progress v-if="tools.retrying" class="spinner" aria-hidden="true"></progress>
        <Icon v-else name="refresh" />
        {{ tools.retrying ? t('tools.failed.retrying') : t('tools.failed.retry') }}
      </button>
    </div>
  </section>
</template>
