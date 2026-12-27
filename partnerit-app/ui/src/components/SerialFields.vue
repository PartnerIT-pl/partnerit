<script setup lang="ts">
// The serial port of a device's console and the settings of its line, for the Connect dialogs and for a recorded way in.
//   - The ports are those of the core's computer, by the name of the adapter and the device; the list follows what is
//     plugged in (serial-ports.ts). One radio per port: there are a few at most. A port this account may not open can be
//     chosen, and then says which group may and how to join it. A chosen port that is not there now stays, marked, because
//     a recorded adapter may be unplugged. The only port there is is chosen by itself.
//   - The speed is asked for always, because it differs between devices; the rest of the line is folded with what it is
//     now in its name, since almost every device uses 8N1.
// `pick` false: the port is settled (a recorded way in) and only the line can be changed for this connection.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { SerialPort } from '../api'
import { coreLabel, coreRow } from '../cores'
import { accountOf, adapterText, frameText, groupCommand, type SerialDraft } from '../serial-line'
import { useSerialPorts } from '../serial-ports'
import { errorText } from '../text'
import CopyCommand from './ui/CopyCommand.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = withDefaults(
  defineProps<{
    modelValue: SerialDraft
    /** The core whose computer has the port; undefined: one this window is not linked to, so its ports cannot be listed. */
    core: string | null | undefined
    errors: { port?: string; baud?: string }
    pick?: boolean
    /** The computer's "ready" lines, which a recorded way in does not keep. */
    ready?: boolean
    /** The refusal stands above the form already: it is not said twice. */
    refused?: boolean
  }>(),
  { pick: true, ready: false, refused: false },
)
const emit = defineEmits<{ 'update:modelValue': [value: SerialDraft]; edited: [field: 'port' | 'baud']; /** The core's own label, for a record. */ listed: [core: string] }>()
const { t, te } = useI18n()
const set = (part: Partial<SerialDraft>) => emit('update:modelValue', { ...props.modelValue, ...part })

const list = useSerialPorts(() => props.core)
const local = computed(() => coreRow(props.core)?.transport === 'local')
const where = computed(() => (local.value || !coreRow(props.core) ? t('console.serial.portLocal') : t('console.serial.portOn', { core: coreLabel(t, coreRow(props.core)) })))
const ports = computed<(SerialPort & { gone?: boolean })[]>(() => {
  const all = list.view?.ports ?? []
  const { port } = props.modelValue
  return port && !all.some((p) => p.port === port) ? [...all, { port, device: port, usb: null, allowed: true, group: null, gone: Boolean(list.view) }] : all
})
const chosen = computed(() => list.view?.ports.find((p) => p.port === props.modelValue.port))
const command = computed(() => (chosen.value && !chosen.value.allowed ? groupCommand(chosen.value.group, accountOf(list.view?.core)) : null))
watch(
  () => list.view,
  (now) => {
    if (!now) return
    emit('listed', now.core)
    if (props.pick && !props.modelValue.port && now.ports.length === 1) set({ port: now.ports[0].port, device: now.ports[0].device })
  },
)
function choose(port: string): void {
  set({ port, device: ports.value.find((p) => p.port === port)?.device })
  emit('edited', 'port')
}

/** The usual speeds, also before the core has listed its own. */
const USUAL = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600, 1500000]
const speeds = computed(() => list.view?.speeds ?? USUAL)
const other = ref(!USUAL.includes(Number(props.modelValue.baud)))
const custom = ref<HTMLInputElement | null>(null)
function speed(value: string): void {
  emit('edited', 'baud')
  other.value = value === 'other'
  set({ baud: other.value ? '' : value })
  if (other.value) void nextTick(() => custom.value?.focus())
}
/** Open from the start when it holds something else than what almost every device uses. */
const unusual = props.modelValue.flow !== 'none' || frameText(props.modelValue) !== '8N1' || !props.modelValue.readyLines
const summary = computed(() => t('console.serial.more', { frame: frameText(props.modelValue), flow: t(`console.serial.flowIs.${props.modelValue.flow}`) }))
</script>

<template>
  <div class="serial-fields" data-testid="serial-fields">
    <fieldset v-if="pick" class="choice-list serial-ports" :aria-describedby="errors.port ? 'serial-port-error' : undefined" data-testid="serial-ports" :data-count="list.view?.ports.length">
      <legend>{{ where }}</legend>
      <p v-if="core === undefined" class="field-hint" data-testid="serial-ports-elsewhere">{{ t('console.serial.elsewhere') }}</p>
      <p v-else-if="list.problem" class="message" data-tone="danger" data-testid="serial-ports-problem"><Icon name="alert" /><span>{{ errorText(t, te, list.problem) }}</span></p>
      <p v-else-if="!list.view" class="muted" role="status">{{ t('common.loading') }}</p>
      <p v-else-if="!list.view.ports.length" class="message" data-tone="info" data-testid="serial-ports-none"><Icon name="info" /><span>{{ t('console.serial.none') }}</span></p>
      <label v-for="p in ports" :key="p.port" class="choice connect-way" data-testid="serial-port" :data-port="p.port" :data-allowed="p.allowed" :data-gone="p.gone || undefined">
        <input type="radio" name="serial-port" :value="p.port" :checked="p.port === modelValue.port" :aria-invalid="errors.port ? true : undefined" @change="choose(p.port)" />
        <span class="choice-text">
          <span class="connect-way-line">
            <span v-if="!p.gone && core !== undefined"><PlainText :text="adapterText(p) ?? t('console.serial.builtIn')" /></span>
            <code><PlainText :text="p.device" /></code>
            <StatusBadge v-if="p.gone" tone="warning" icon="ban" data-testid="serial-port-gone">{{ t('console.serial.gone') }}</StatusBadge>
            <StatusBadge v-else-if="!p.allowed" tone="warning" icon="lock" data-testid="serial-port-denied">{{ t('console.serial.denied') }}</StatusBadge>
          </span>
          <span v-if="p.usb?.serial" class="muted choice-detail"><PlainText :text="t('console.serial.number', { serial: p.usb.serial })" /></span>
        </span>
      </label>
      <p v-if="errors.port" id="serial-port-error" class="field-error" data-testid="serial-port-error"><Icon name="alert" /><span>{{ errors.port }}</span></p>
      <span class="visually-hidden" role="status">{{ list.view ? t('console.serial.count', { n: list.view.ports.length }) : '' }}</span>
    </fieldset>
    <div v-if="chosen && !chosen.allowed && !refused" class="message" data-tone="info" data-testid="serial-denied-note">
      <Icon name="lock" />
      <div class="stack">
        <p>{{ chosen.group ? t('console.serial.deniedGroup', { group: chosen.group }) : t('console.serial.deniedAny') }}</p>
        <template v-if="command"><CopyCommand :command="command" testid="serial-denied-command" /><p>{{ t('web.way.problem.runYourself') }}</p></template>
      </div>
    </div>
    <div class="field-row">
      <FormField id="serial-speed" :label="t('console.serial.speed')" :hint="t('console.serial.speedHint')">
        <template #default="{ describedby }">
          <span class="select-wrap">
            <select id="serial-speed" class="input" name="speed" :value="other ? 'other' : modelValue.baud" :aria-describedby="describedby" data-testid="serial-speed" @change="speed(($event.target as HTMLSelectElement).value)">
              <option v-for="s in speeds" :key="s" :value="String(s)">{{ s }}</option>
              <option value="other">{{ t('console.serial.speedOther') }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </template>
      </FormField>
      <FormField v-if="other" id="serial-speed-other" :label="t('console.serial.speedCustom')" :hint="t('console.serial.speedCustomHint')" :error="errors.baud" error-testid="serial-speed-error">
        <template #default="{ describedby, invalid }">
          <input id="serial-speed-other" ref="custom" type="text" inputmode="numeric" name="speed-other" autocomplete="off" class="input" :value="modelValue.baud" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="serial-speed-other" @input="(set({ baud: ($event.target as HTMLInputElement).value }), emit('edited', 'baud'))" />
        </template>
      </FormField>
    </div>
    <details class="fields-more" :open="unusual || undefined" data-testid="serial-more">
      <summary>{{ summary }}</summary>
      <div class="field-row">
        <FormField id="serial-data" v-slot="{ describedby }" :label="t('console.serial.dataBits')">
          <span class="select-wrap">
            <select id="serial-data" class="input" name="data-bits" :value="modelValue.dataBits" :aria-describedby="describedby" data-testid="serial-data" @change="set({ dataBits: Number(($event.target as HTMLSelectElement).value) })">
              <option v-for="n in [8, 7, 6, 5]" :key="n" :value="n">{{ n }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="serial-parity" v-slot="{ describedby }" :label="t('console.serial.parity')">
          <span class="select-wrap">
            <select id="serial-parity" class="input" name="parity" :value="modelValue.parity" :aria-describedby="describedby" data-testid="serial-parity" @change="set({ parity: ($event.target as HTMLSelectElement).value as SerialDraft['parity'] })">
              <option v-for="p in ['none', 'even', 'odd']" :key="p" :value="p">{{ t(`console.serial.parityIs.${p}`) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="serial-stop" v-slot="{ describedby }" :label="t('console.serial.stopBits')">
          <span class="select-wrap">
            <select id="serial-stop" class="input" name="stop-bits" :value="modelValue.stopBits" :aria-describedby="describedby" data-testid="serial-stop" @change="set({ stopBits: Number(($event.target as HTMLSelectElement).value) })">
              <option v-for="n in [1, 2]" :key="n" :value="n">{{ n }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
        <FormField id="serial-flow" v-slot="{ describedby }" :label="t('console.serial.flow')">
          <span class="select-wrap">
            <select id="serial-flow" class="input" name="flow" :value="modelValue.flow" :aria-describedby="describedby" data-testid="serial-flow" @change="set({ flow: ($event.target as HTMLSelectElement).value as SerialDraft['flow'] })">
              <option v-for="f in ['none', 'rtscts', 'xonxoff']" :key="f" :value="f">{{ t(`console.serial.flowName.${f}`) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </FormField>
      </div>
      <label v-if="ready" class="choice serial-ready">
        <input type="checkbox" name="ready-lines" :checked="modelValue.readyLines" aria-describedby="serial-ready-hint" data-testid="serial-ready" @change="set({ readyLines: ($event.target as HTMLInputElement).checked })" />
        <span class="choice-text"><span>{{ t('console.serial.ready') }}</span><span id="serial-ready-hint" class="muted choice-detail">{{ t('console.serial.readyHint') }}</span></span>
      </label>
    </details>
  </div>
</template>
