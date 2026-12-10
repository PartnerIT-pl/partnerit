<script setup lang="ts">
// The Beads database an issue belongs to, in words: the database of a system (by the system's name when the registry
// has one), of an area, or the general one. The identifier itself (`system:<uuid>`, `area:<id>`, `general`) is what
// the filter takes, so it stays available as the title of the text.
const props = defineProps<{ id: string; systemId?: string | null }>()
const { t } = useI18n()
const kind = computed(() => (props.id === 'general' ? 'general' : props.id.startsWith('area:') ? 'area' : props.id.startsWith('system:') ? 'system' : 'other'))
const rest = computed(() => props.id.slice(props.id.indexOf(':') + 1))
</script>

<template>
  <span v-if="kind === 'general'">{{ t('issues.general') }}</span>
  <span v-else-if="kind === 'area'">{{ t('issues.area', { name: rest }) }}</span>
  <SystemRef v-else-if="kind === 'system'" :id="systemId ?? rest" />
  <code v-else>{{ id }}</code>
</template>
