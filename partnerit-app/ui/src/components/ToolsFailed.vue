<script setup lang="ts">
// The window's tools did not start (src-tauri/src/tools_status.rs): a band under the top bar of the workspace, in the
// inline message pattern (`.message`), that stays until the tools run. It says what does not work, why in plain
// words (the reason's code), and offers "Try again"; the English detail of the failure is secondary, folded in a
// disclosure (content-first-noise-reduction: rarely needed material in <details>). The band is not a dialog and takes
// no focus: the terminals keep the keyboard. It is announced once, assertively, when it appears (the work the user is
// about to do is refused), and a retry that still fails is announced politely. While the retry runs the button stays
// focusable and says so (aria-disabled, a spinner: ui-components/spinner); the state is then `starting`, and the
// band keeps the last reason.
// The same band says that the tools run but their audit log cannot be written (`ready` with `audit`, crates/audit): agents are
// refused until it can. The core tries again by itself, so the band comes and goes without the person; both are announced, and
// the keyboard that was in it goes back to the terminal. A log whose file changed is never continued: a try does nothing, so
// the band leads to the audit instead of offering one.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { recentTime } from '../datetime'
import { announce } from '../notify'
import { showView } from '../panels'
import { errorText } from '../text'
import { auditFailure, retryTools, tools, toolsFailure } from '../tools'
import { focusActiveTerminal } from '../workspace'
import DetailText from './ui/DetailText.vue'
import Icon from './ui/Icon.vue'
import { vCard } from '../scroll-ends'

const { t, te } = useI18n()
const reason = computed(() => toolsFailure())
const audit = computed(() => auditFailure())
const reasonText = computed(() => {
  if (audit.value) {
    const known = `tools.audit.reason.${audit.value.code}`
    const why = t(te(known) ? known : 'tools.audit.reason.other')
    return audit.value.retrying ? `${why} ${t('tools.audit.again')}` : why
  }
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

const band = ref<HTMLElement | null>(null)
watch(
  () => ({ code: audit.value?.code ?? null, core: tools.core, works: tools.status?.state === 'ready' && !audit.value }),
  async (now, before) => {
    const other = before && now.core !== before.core
    if (now.code && (now.code !== before?.code || other)) announce(t('tools.audit.announce', { reason: reasonText.value }), 'assertive')
    else if (before?.code && now.works && !other) announce(t('tools.audit.ended'))
    // The button that had the keyboard goes, with the band or for the one of another reason.
    const had = band.value?.contains(document.activeElement) ?? false
    await nextTick()
    if (!had || (document.activeElement && document.activeElement !== document.body)) return
    const next = band.value?.querySelector<HTMLElement>('button')
    if (next) next.focus()
    else focusActiveTerminal()
  },
  { immediate: true },
)

async function retry(): Promise<void> {
  if (tools.retrying) return
  const log = Boolean(audit.value)
  await retryTools()
  if (log && audit.value) announce(t('tools.audit.stillFailing'))
  // (That the log can be written again is said above, however it came.)
  else if (tools.status?.state === 'failed') announce(t('tools.failed.stillFailing'))
  else if (!log && tools.status?.state === 'ready') announce(t('tools.failed.started'))
}
</script>

<template>
  <section
    v-if="reason || audit"
    ref="band"
    v-card
    class="message tools-failed"
    data-tone="danger"
    aria-labelledby="tools-failed-title"
    data-testid="tools-failed"
    :data-code="reason?.code ?? audit?.code"
    :data-busy="tools.retrying"
  >
    <Icon name="alert" />
    <div class="tools-failed-body">
      <!-- The heading runs into its first sentence, so the band stays a few lines high. -->
      <div class="tools-failed-lead">
        <h2 id="tools-failed-title" class="tools-failed-title">{{ t(audit ? 'tools.audit.title' : 'tools.failed.title') }}</h2>
        {{ t(audit ? 'tools.audit.effect' : 'tools.failed.effect') }}
      </div>
      <p data-testid="tools-failed-reason"><strong>{{ t('tools.failed.why') }}</strong> {{ reasonText }}</p>
      <p v-if="retryError" class="tools-failed-retry-error" data-testid="tools-failed-retry-error">
        {{ t('tools.failed.retryFailed', { detail: retryError }) }}
      </p>
      <details class="tools-failed-details">
        <summary>{{ t('tools.failed.details') }}</summary>
        <p v-if="audit" class="tools-failed-since">{{ t('tools.audit.since', { time: recentTime(audit.since), step: t(`tools.audit.step.${audit.operation}`) }) }}</p>
        <code class="tools-failed-detail" data-testid="tools-failed-detail"><DetailText :text="audit?.reason ?? reason?.detail" /></code>
      </details>
    </div>
    <div class="link-band-actions">
      <button v-if="audit && !audit.retrying" type="button" class="btn" data-testid="tools-show-audit" @click="showView('audit')">
        <Icon name="list" />{{ t('tools.audit.show') }}
      </button>
      <button
        v-else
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
