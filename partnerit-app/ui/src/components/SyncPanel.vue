<script setup lang="ts">
// The synchronisation panel: what is waiting to be sent to the server and why something is not going, in words, with
// "Send now". The indicator (its state and the number of items waiting) is in the status bar (StatusBar.vue). The
// data is the window's status (src-tauri/src/sync.rs): counts and the library's own error texts, never an item's
// content.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { timeOfDay } from '../datetime'
import { api, asApiError, type SyncProblem } from '../api'
import { withKeys } from '../keyboard'
import { closeSide } from '../panels'
import { services } from '../services'
import { errorText } from '../text'
import Icon, { type IconName } from './ui/Icon.vue'
import SidePanel from './ui/SidePanel.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te } = useI18n()
const sending = ref(false)
const problem = ref<string | null>(null)

const view = computed(() => services.sync)
const lastSuccess = computed(() => {
  const ms = view.value?.last_success_ms
  return ms ? timeOfDay(ms) : null
})

const sentence = computed(() => {
  const v = view.value
  if (!v) return t('sync.say.stopped')
  if (v.state === 'halted' && v.halt) return te(`sync.halt.${v.halt}`) ? t(`sync.halt.${v.halt}`) : v.halt
  return t(`sync.say.${v.state}`)
})

const STATE: Record<string, { tone: 'success' | 'warning' | 'danger' | 'info' | 'neutral'; icon: IconName }> = {
  up_to_date: { tone: 'success', icon: 'cloudCheck' },
  sending: { tone: 'info', icon: 'cloudUp' },
  offline: { tone: 'warning', icon: 'cloudOff' },
  halted: { tone: 'danger', icon: 'ban' },
  problem: { tone: 'danger', icon: 'alert' },
  stopped: { tone: 'neutral', icon: 'cloud' },
}
const state = computed(() => STATE[view.value?.state ?? 'stopped'])
// "Send now" stays focusable while it cannot run (aria-disabled), and says why through the sentence above it.
const unavailable = computed(() => sending.value || !view.value || view.value.state === 'stopped')

// A stream this page has no word for yet is shown by its own name, not by a catalogue key.
const streamName = (stream: string) => (te(`sync.stream.${stream}`) ? t(`sync.stream.${stream}`) : stream)

function problemText(p: SyncProblem): string {
  const stream = p.stream ? streamName(p.stream) : ''
  return te(`sync.problem.${p.kind}`) ? t(`sync.problem.${p.kind}`, { stream, detail: p.detail }) : p.detail
}

async function sendNow(): Promise<void> {
  if (unavailable.value) return
  sending.value = true
  problem.value = null
  try {
    services.sync = await api.syncSendNow()
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
  } finally {
    sending.value = false
  }
}
</script>

<template>
  <SidePanel
    id="sync-panel"
    :open="services.syncOpen"
    :title="t('sync.title')"
    testid="sync-panel"
    close-testid="sync-close"
    :close-label="t('sync.close')"
    :close-tip="withKeys(t('sync.close'), 'sync')"
    @close="closeSide()"
  >
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="sync-error"><Icon name="alert" /><span>{{ problem }}</span></p>
    <div class="entry-line">
      <StatusBadge :tone="state.tone" :icon="state.icon">{{ t(`sync.state.${view?.state ?? 'stopped'}`) }}</StatusBadge>
    </div>
    <p data-testid="sync-say" :data-state="view?.state ?? 'stopped'">{{ sentence }}</p>
    <p class="muted" data-testid="sync-last">{{ lastSuccess ? t('sync.lastSuccess', { time: lastSuccess }) : t('sync.never') }}</p>
    <div class="actions">
      <button
        type="button"
        class="btn btn-primary"
        data-testid="sync-send-now"
        :aria-disabled="unavailable"
        @click="sendNow()"
      >
        <Icon name="refresh" />{{ sending ? t('sync.sending') : t('sync.sendNow') }}
      </button>
    </div>
    <h3 class="panel-section-title">{{ t('sync.streams') }}</h3>
    <ul class="stream-list" data-testid="sync-streams">
      <li v-for="s in view?.streams ?? []" :key="s.stream" :data-testid="`sync-stream-${s.stream}`" :data-pending="s.pending">
        <span class="stream-name">{{ streamName(s.stream) }}</span>
        <span class="muted">{{ t('sync.streamLine', { n: s.pending, acked: s.acked, queued: s.queued }) }}</span>
        <StatusBadge v-if="s.blocked" tone="danger" icon="ban">{{ t('sync.streamBlocked') }}</StatusBadge>
      </li>
    </ul>
    <section v-if="view?.problems.length" class="stack" data-testid="sync-problems">
      <p v-for="(p, i) in view.problems" :key="i" class="message" data-tone="danger" data-testid="sync-problem" :data-kind="p.kind"><Icon name="alert" /><span>{{ problemText(p) }}</span></p>
    </section>
    <section v-if="view?.warnings.length" class="stack" data-testid="sync-warnings">
      <h3 class="panel-section-title">{{ t('sync.warnings') }}</h3>
      <p v-for="(w, i) in view.warnings" :key="i" class="muted" data-testid="sync-warning">{{ w }}</p>
    </section>
  </SidePanel>
</template>
