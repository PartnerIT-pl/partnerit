<script setup lang="ts">
// An attempt to connect in the place of the Connect dialog's form (connect-run.ts): to what, how, what it waits for, and
// the one button there is, Cancel, which stops the attempt itself. The state is a polite status line; the seconds next to
// it appear once the wait is noticeable and are not announced. While the attempt asks something, its question is on
// screen instead of this dialog, so "waiting for your answer" is seen only when another question goes first.
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { protocolName } from '../access-text'
import { phaseOf, type ConnectAttempt } from '../connect-attempt'
import type { ConnectRequest } from '../connect-run'
import { coreLabel, coreRow, cores } from '../cores'
import { deviceFrom } from '../entra-rules'
import { tunnelLine } from '../web-ways'
import Icon from './ui/Icon.vue'
import WaitTime from './ui/WaitTime.vue'

const props = defineProps<{ attempt: ConnectAttempt; request: ConnectRequest; stuck: string | null }>()
const emit = defineEmits<{ stop: [] }>()
const { t } = useI18n()

/** A serial port has no address and nobody answers there: it is opened. */
const serial = computed(() => props.request.kind === 'console' && props.request.open.interface === 'serial')
const protocol = computed(() => (props.request.kind === 'console' ? props.request.open.interface : props.request.kind))
const phase = computed(() => phaseOf(props.attempt))
const status = computed(() => {
  if (phase.value === 'cancelling') return t('connect.run.cancelling')
  if (phase.value === 'asking') return t('connect.run.asking')
  // A tunnel opens before the browser starts: the core waits for it to be ready (job-vygv to job-jh8v).
  if (props.attempt.kind === 'web') return t(props.attempt.following ? 'connect.run.page' : props.request.tunnel ? `web.way.opening.${props.request.tunnel.kind}` : 'connect.run.browser')
  if (serial.value) return t('console.run.opening')
  return t('connect.run.answer')
})
const account = computed(() => ('account' in props.request.open ? props.request.open.account : null))
const device = computed(() => (props.request.kind === 'rdp' && props.request.open.entra ? (props.request.open.deviceName ?? deviceFrom(props.request.open.address ?? '')) : null))
const via = computed(() => (props.request.kind === 'vnc' ? props.request.open.via : null))
const core = computed(() => {
  const row = coreRow(props.request.core)
  return row && (cores.view?.cores.length ?? 0) > 1 ? coreLabel(t, row) : null
})

const cancel = ref<HTMLButtonElement | null>(null)
onMounted(() => cancel.value?.focus())
</script>

<template>
  <div class="modal-head">
    <Icon name="plug" />
    <h2 id="connect-title">{{ t('connect.run.title', { host: request.host }) }}</h2>
  </div>
  <dl class="connect-facts">
    <div><dt>{{ t('connect.entry.protocol') }}</dt><dd>{{ protocolName(t, protocol) }}</dd></div>
    <div><dt>{{ t(serial ? 'connect.field.serial_port' : 'connect.field.address') }}</dt><dd><code>{{ request.target }}</code></dd></div>
    <div v-if="account"><dt>{{ t('connect.field.account') }}</dt><dd>{{ account }}</dd></div>
    <div v-if="device"><dt>{{ t('rdp.signIn.device') }}</dt><dd>{{ device }}</dd></div>
    <div v-if="via"><dt>{{ t('connect.field.via') }}</dt><dd><code>{{ via }}</code></dd></div>
    <div v-if="request.tunnel" data-testid="connect-tunnel" :data-kind="request.tunnel.kind"><dt>{{ t('web.way.legend') }}</dt><dd>{{ tunnelLine(t, request.tunnel) }}</dd></div>
    <div v-if="core"><dt>{{ t('connect.dialog.core') }}</dt><dd>{{ core }}</dd></div>
  </dl>
  <p id="connect-hint" class="connect-running" data-testid="connect-running" :data-phase="phase">
    <progress class="spinner" aria-hidden="true"></progress>
    <span role="status">{{ status }}</span>
    <WaitTime data-testid="connect-seconds" />
  </p>
  <p v-if="stuck" class="message" data-tone="danger" role="alert" data-testid="connect-stuck"><Icon name="alert" /><span>{{ stuck }}</span></p>
  <div class="actions">
    <button ref="cancel" type="button" class="btn" :aria-disabled="phase === 'cancelling'" data-testid="connect-stop" @click="emit('stop')">{{ t('connect.dialog.cancel') }}</button>
  </div>
</template>
