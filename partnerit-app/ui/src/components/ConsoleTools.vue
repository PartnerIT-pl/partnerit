<script setup lang="ts">
// What the bar over a device's console says besides whose it is: that Telnet is not encrypted, for as long as the console is
// open; the settings of a serial line, since a wrong speed shows as garbage; and Send Break, while the person's keys reach
// the device. A Break is no character, so no key can type it. It asks nothing: the button names it, says in its tooltip
// what it is for, and stands apart from the terminal.
import { computed, onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApiError, type SessionRow } from '../api'
import Icon from './ui/Icon.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ row: SessionRow; /** The person's keys reach the console. */ types: boolean }>()
const emit = defineEmits<{ failed: [error: ApiError | null]; sent: [] }>()
const { t } = useI18n()
const line = computed(() => props.row.console?.line)
const state = ref<'idle' | 'sending' | 'sent'>('idle')
let timer = 0

async function sendBreak(): Promise<void> {
  if (state.value === 'sending') return
  window.clearTimeout(timer)
  state.value = 'sending'
  emit('failed', null)
  try {
    await api.consoleSessionBreak(props.row.name, props.row.core)
    state.value = 'sent'
    timer = window.setTimeout(() => (state.value = 'idle'), 2500)
    emit('sent')
  } catch (e) {
    state.value = 'idle'
    emit('failed', asApiError(e))
  }
}
onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <span class="console-tools" data-testid="console-tools">
    <StatusBadge v-if="row.console && !row.console.encrypted" v-tip="t('console.unencrypted.tip')" tone="warning" icon="shieldOff" data-testid="console-unencrypted">{{ t('console.unencrypted.short') }}</StatusBadge>
    <span v-if="line" v-tip="t('console.serial.lineTip')" class="muted" data-testid="console-line">{{ line }}</span>
    <button v-if="types" v-tip="t('console.break.tip')" type="button" class="btn btn-sm" :aria-disabled="state === 'sending'" data-testid="console-break" :data-state="state" @click="sendBreak()">
      <Icon :name="state === 'sent' ? 'check' : 'ban'" />{{ t(state === 'sent' ? 'console.break.sent' : 'console.break.send') }}
    </button>
    <span class="visually-hidden" role="status">{{ state === 'sent' ? t('console.break.sent') : '' }}</span>
  </span>
</template>
