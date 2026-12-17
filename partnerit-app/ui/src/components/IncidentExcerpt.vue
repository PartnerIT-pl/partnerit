<script setup lang="ts">
// The lines around a detected secret with the value (or, in the redacted text, its marker) set apart: a frame and a heavy
// line under it, not colour alone, and words for a screen reader where it starts and where it ends. The numbers are of the
// original output or command. A long line wraps. The text is not trusted (excerpt-lines.ts).
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { excerptLines } from '../excerpt-lines'

const props = defineProps<{
  text: string
  mark: { start: number; end: number } | null
  firstLine: number
  cutStart: boolean
  cutEnd: boolean
  /** The text is the redacted one: the mark is the marker in the place of the value. */
  redacted: boolean
}>()
const { t } = useI18n()
const lines = computed(() => excerptLines(props.text, props.mark, props.firstLine))
const label = computed(() => {
  const from = lines.value[0].number
  const to = lines.value[lines.value.length - 1].number
  return from === to ? t('incidents.excerpt.line', { n: from }) : t('incidents.excerpt.lines', { from, to })
})
const word = (end: 'start' | 'end') => t(`incidents.excerpt.${props.redacted ? 'marker' : 'value'}.${end}`)
</script>

<template>
  <div class="excerpt" role="group" :aria-label="label" dir="ltr" data-testid="incident-excerpt" :data-redacted="redacted">
    <div v-for="(l, i) in lines" :key="l.number" class="excerpt-line">
      <span class="excerpt-number" aria-hidden="true">{{ l.number }}</span>
      <code><span v-if="cutStart && !i" class="excerpt-cut" aria-hidden="true">…</span><template v-for="(p, j) in l.parts" :key="j"><mark v-if="p.value" class="excerpt-value" data-testid="incident-value"><span v-if="p.first" class="visually-hidden">{{ ` ${word('start')} ` }}</span><template v-for="(x, k) in p.pieces" :key="k"><span v-if="x.code" class="unseen">{{ x.text }}</span><template v-else>{{ x.text }}</template></template><span v-if="p.last" class="visually-hidden">{{ ` ${word('end')} ` }}</span></mark><template v-for="(x, k) in p.pieces" v-else :key="k"><span v-if="x.code" class="unseen">{{ x.text }}</span><template v-else>{{ x.text }}</template></template></template><span v-if="cutEnd && i === lines.length - 1" class="excerpt-cut" aria-hidden="true">…</span></code>
    </div>
  </div>
</template>
