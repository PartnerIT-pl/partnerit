<script setup lang="ts">
// A command the person runs in a terminal of their own: shown whole, with a button that copies it (ui-components/
// copy-button: the button is named after what it copies, says the result in its own word and in a status line, and
// says it too when the clipboard refuses). PartnerIT does not run it.
import { onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from './Icon.vue'
import { commandParts } from '../../text'

const props = defineProps<{ command: string; testid?: string }>()
const { t } = useI18n()
const state = ref<'copied' | 'failed' | null>(null)
let timer = 0

async function copy(): Promise<void> {
  window.clearTimeout(timer)
  try {
    await navigator.clipboard.writeText(props.command)
    state.value = 'copied'
  } catch {
    state.value = 'failed'
  }
  timer = window.setTimeout(() => (state.value = null), 2000)
}
onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <span class="copy-command" :data-testid="testid">
    <code dir="ltr"><template v-for="(part, i) in commandParts(command)" :key="i"><span class="copy-command-part">{{ part }}</span><wbr /></template></code>
    <button type="button" class="btn btn-sm" :aria-label="t('common.copyCommand', { command })" :data-state="state ?? undefined" data-testid="copy-command" @click="copy()">
      <Icon :name="state === 'copied' ? 'check' : state === 'failed' ? 'alert' : 'copy'" />{{ t(state === 'copied' ? 'common.copied' : state === 'failed' ? 'common.copyFailed' : 'common.copy') }}
    </button>
    <span class="visually-hidden" role="status">{{ state ? t(state === 'copied' ? 'common.copied' : 'common.copyFailed') : '' }}</span>
  </span>
</template>
