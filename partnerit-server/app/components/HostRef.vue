<script setup lang="ts">
// A host as a row names it: by its machine name when the registry of systems has one, by its identifier otherwise.
const props = defineProps<{ id: string | null | undefined; name?: string | null }>()
const { t } = useI18n()
const { hostName } = useDirectory()
const known = computed(() => props.name || hostName(props.id))
</script>

<template>
  <NoValue v-if="!id" />
  <span v-else-if="isOrigin(id)"><code>{{ id }}</code> <span class="cell-sub">{{ t('common.page') }}</span></span>
  <span v-else-if="known">{{ known }}</span>
  <CopyValue v-else :value="id" :what="t('common.hostId')" short />
</template>
