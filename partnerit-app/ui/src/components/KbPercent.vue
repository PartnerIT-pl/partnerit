<script setup lang="ts">
// How full something is: the number, after a thin bar that says the same to the eye that looks down a column, and `of`, what
// it is said of. From 90 % on it is marked as nearly full, by an icon and a word, not by colour alone. The bar is drawn with
// attributes, because the page's content policy allows no style attribute.
import { useI18n } from 'vue-i18n'
import { NEARLY_FULL } from '../kb-facts'
import Icon from './ui/Icon.vue'

defineProps<{ percent: number; of?: string }>()
const { t } = useI18n()
</script>

<template>
  <span class="fact-percent" :data-full="percent >= NEARLY_FULL || undefined">
    <svg class="fact-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <rect class="fact-bar-all" width="100" height="6" />
      <rect class="fact-bar-used" :width="Math.min(100, Math.max(0, percent))" height="6" />
    </svg>
    <span>{{ percent }}%</span>
    <template v-if="percent >= NEARLY_FULL"><Icon name="alert" /><span class="visually-hidden">{{ t('kb.fact.nearlyFull') }}</span></template>
    <span v-if="of" class="fact-percent-of">{{ of }}</span>
  </span>
</template>
