<script setup lang="ts">
// Where one is in a task of several steps: the steps that are known, in order, joined by a line. Each has a marker: a
// check when it is finished, its number on a filled circle for the current one (`aria-current="step"`), its number in an
// outline for one to come. With `working` a ring turns around the current marker: that step is being carried out now,
// without a hand of the person. It is a map, not a control: going back is the Back button's job. It promises no total: a
// step that depends on what an earlier one finds is listed once that is known, and no line leads on from the last one.
// The numbers are drawn by the styles (a counter), so the text of a step is its name.
import { useI18n } from 'vue-i18n'
import Icon from './Icon.vue'

const props = defineProps<{
  /** The names of the steps, in order. */ steps: string[]
  /** The index of the current step. */ current: number
  /** The current step is finished too. */ finished?: boolean
  /** The current step is being carried out now. */ working?: boolean
}>()
const { t } = useI18n()
const done = (i: number) => i < props.current || (i === props.current && props.finished)
</script>

<template>
  <ol class="step-trail" role="list" :aria-label="t('common.steps')" :data-working="working || undefined" data-testid="step-trail">
    <li v-for="(s, i) in steps" :key="s" :aria-current="i === current ? 'step' : undefined" :data-done="done(i) || undefined">
      <span class="step-mark" aria-hidden="true" :data-working="(working && i === current && !done(i)) || undefined"><Icon v-if="done(i)" name="check" /></span><span class="step-name">{{ s }}</span>
      <span v-if="done(i)" class="visually-hidden">({{ t('common.stepDone') }})</span>
    </li>
  </ol>
</template>
