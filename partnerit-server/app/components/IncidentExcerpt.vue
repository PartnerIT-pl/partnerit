<script setup lang="ts">
// What was found, as the window shows it to the person who decides (partnerit-app/ui, IncidentEvidence.vue), with the mark
// in the place of the secret: the secret itself never comes to the server. The mark has a frame and weight, not colour
// alone, and words for a screen reader where it starts and ends. A long line wraps.
import type { IncidentRow } from '~/utils/api-types'
import { excerptLines } from '~/utils/excerpt-lines'

const props = defineProps<{ incident: IncidentRow }>()
const { t, te, n } = useI18n()
const excerpt = computed(() => props.incident.excerpt ?? null)
// The line's number is unknown for some: then the lines have none, rather than wrong ones.
const lines = computed(() => (excerpt.value ? excerptLines(excerpt.value.text, excerpt.value.marker, excerpt.value.first_line ?? 1) : []))
const numbered = computed(() => typeof excerpt.value?.first_line === 'number')
const label = computed(() => {
  if (!numbered.value) return t('incidents.excerpt.title')
  const from = lines.value[0]!.number
  const to = lines.value[lines.value.length - 1]!.number
  return from === to ? t('incidents.excerpt.line', { n: from }) : t('incidents.excerpt.lines', { from, to })
})
const missing = computed(() => {
  const why = props.incident.excerpt_missing
  if (mayBeTheRest(props.incident)) return t('incidents.tooManyRest', { count: n(props.incident.occurrences ?? 0) })
  // A secret by its rule, not an output that could not be checked: a command in the background that had not ended
  // (partnerit-app/crates/mcp/src/secret_hooks.rs, `early`).
  if (why === 'not_checked' && !isUnchecked(props.incident)) return t('incidents.notSeen')
  return t(`incidents.missing.${!why ? 'old' : te(`incidents.missing.${why}`) ? why : 'other'}`)
})
</script>

<template>
  <div class="incident-evidence">
    <p class="incident-did"><IncidentSubject :incident="incident" /></p>
    <div v-if="excerpt" class="excerpt" role="group" :aria-label="label" dir="ltr" :data-numbered="numbered">
      <div v-for="(l, i) in lines" :key="l.number" class="excerpt-line">
        <span class="excerpt-number" aria-hidden="true">{{ numbered ? l.number : '' }}</span>
        <code><span v-if="excerpt.cut_start && !i" class="excerpt-cut" aria-hidden="true">…</span><template v-for="(p, j) in l.parts" :key="j"><mark v-if="p.value" class="excerpt-value"><span v-if="p.first" class="visually-hidden">{{ ` ${t('incidents.excerpt.start')} ` }}</span><PlainText :pieces="p.pieces" /><span v-if="p.last" class="visually-hidden">{{ ` ${t('incidents.excerpt.end')} ` }}</span></mark><PlainText v-else :pieces="p.pieces" /></template><span v-if="excerpt.cut_end && i === lines.length - 1" class="excerpt-cut" aria-hidden="true">…</span></code>
      </div>
    </div>
    <p v-else>{{ missing }}</p>
    <p v-if="!isUnchecked(incident)" class="muted">{{ t('incidents.neverSecret') }}</p>
  </div>
</template>
