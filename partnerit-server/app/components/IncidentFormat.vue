<script setup lang="ts">
// What the format of the detected secret alone says (the application's offline check): a hint for the person who judges
// the incident, not a state of it. So it is a sentence with a neutral icon, never a badge, and the words carry the
// difference. `unknown` and null (most incidents) have nothing to say and show nothing. `note` adds what the hint
// rests on and does not say.
import type { IncidentRow } from '~/utils/api-types'

const props = defineProps<{ format: IncidentRow['format']; note?: boolean }>()
const { t } = useI18n()
const said = computed(() => formatHint(props.format))
</script>

<template>
  <span v-if="said" class="format-hint" :data-format="said">
    <AppIcon name="info" />
    <span>{{ t(`incidents.format.${said}`) }}<span v-if="note" class="cell-sub">{{ t(`incidents.formatNote.${said}`) }}</span></span>
  </span>
</template>
