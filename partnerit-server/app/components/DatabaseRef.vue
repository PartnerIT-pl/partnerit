<script setup lang="ts">
// The Beads database an issue belongs to, in words: the database of a system (by the system's name when the row or the
// registry has one, or that the reader has no access to it, with the system's identifier under it), of an area, or the general one. The database identifier
// itself (`system:<uuid>`, `area:<id>`, `general`) is what the filter takes; the issue's page shows it.
const props = withDefaults(defineProps<{ id: string; systemId?: string | null; systemName?: string | null; systemHidden?: boolean; systemNamesake?: boolean; systemWorkspace?: string | null; withId?: boolean }>(), { systemId: null, systemName: undefined, systemNamesake: undefined, systemWorkspace: null, systemHidden: false, withId: true })
const { t } = useI18n()
const kind = computed(() => (props.id === 'general' ? 'general' : props.id.startsWith('area:') ? 'area' : props.id.startsWith('system:') ? 'system' : 'other'))
const rest = computed(() => props.id.slice(props.id.indexOf(':') + 1))
</script>

<template>
  <span v-if="kind === 'general'">{{ t('issues.general') }}</span>
  <span v-else-if="kind === 'area'">{{ t('issues.area', { name: rest }) }}</span>
  <SystemRef v-else-if="kind === 'system'" :id="systemId ?? rest" :name="systemName" :hidden="systemHidden" :namesake="systemNamesake" :workspace="systemWorkspace" :with-id="withId" />
  <code v-else>{{ id }}</code>
</template>
