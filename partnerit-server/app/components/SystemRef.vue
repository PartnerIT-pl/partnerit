<script setup lang="ts">
// A system as a row names it: by its name when the registry of systems has one (then it links to the system's
// knowledge), by its identifier otherwise. Nothing is invented in place of a missing name.
const props = defineProps<{ id: string | null | undefined; name?: string | null; link?: boolean }>()
const { t } = useI18n()
const { systemName } = useDirectory()
const known = computed(() => props.name || systemName(props.id))
</script>

<template>
  <NoValue v-if="!id" />
  <span v-else-if="isOrigin(id)"><code>{{ id }}</code> <span class="cell-sub">{{ t('common.page') }}</span></span>
  <span v-else-if="id === UNASSIGNED_SYSTEM" class="muted">{{ t('knowledge.unassigned') }}</span>
  <NuxtLink v-else-if="known && link !== false" :to="`/knowledge/${segment(id)}`">{{ known }}</NuxtLink>
  <span v-else-if="known">{{ known }}</span>
  <CopyValue v-else :value="id" :what="t('common.systemId')" short />
</template>
