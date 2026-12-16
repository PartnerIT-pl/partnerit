<script setup lang="ts">
// Where one is in a task of several steps: the steps that are known, in order, the finished ones with a check mark, the
// current one in bold (`aria-current="step"`). It is a map, not a control: going back is the Back button's job. It
// promises no total: a step that depends on what an earlier one finds is listed once that is known.
import { useI18n } from 'vue-i18n'
import Icon from './Icon.vue'

defineProps<{ /** The names of the steps, in order. */ steps: string[]; /** The index of the current step. */ current: number; /** The current step is finished too. */ finished?: boolean }>()
const { t } = useI18n()
</script>

<template>
  <ol class="step-trail" role="list" :aria-label="t('common.steps')" data-testid="step-trail">
    <li v-for="(s, i) in steps" :key="s" :aria-current="i === current ? 'step' : undefined" :data-done="i < current || (i === current && finished) || undefined">
      <Icon v-if="i < current || (i === current && finished)" name="check" /><span>{{ s }}</span>
      <span v-if="i < current || (i === current && finished)" class="visually-hidden">({{ t('common.stepDone') }})</span>
    </li>
  </ol>
</template>
