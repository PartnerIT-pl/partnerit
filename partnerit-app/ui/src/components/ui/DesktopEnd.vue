<script setup lang="ts">
// Why a desktop, a page or a display ended (desktop-end.ts): one sentence, and what the server added to it.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { endWords } from '../../desktop-end'
import Icon from './Icon.vue'

const props = defineProps<{ code: string | null; reason: string | null; /** Its own sentence of the end, when the view has one. */ said?: string }>()
const { t } = useI18n()
const words = computed(() => endWords(props.code, props.reason))
const why = computed(() => {
  const w = words.value.why
  return w && ('key' in w ? t(`desktop.why.${w.key}`) : w.text)
})
</script>

<template>
  <p class="term-status desktop-end" data-tone="neutral" role="status">
    <Icon name="power" /><span class="desktop-end-text">
      <span v-if="said" data-testid="display-end">{{ said }}</span>
      <span v-else-if="words.sentence" data-testid="desktop-end" :data-code="code ?? ''">{{ t(`desktop.end.${code ?? 'ended'}`) }}</span>
      <span v-if="why" :class="{ muted: said || words.sentence }" data-testid="desktop-reason">{{ t('rdp.view.reason', { reason: why }) }}</span>
    </span>
  </p>
</template>
