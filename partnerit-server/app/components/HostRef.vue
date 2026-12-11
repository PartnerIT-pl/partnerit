<script setup lang="ts">
// A host as a row names it: by its machine name when the row or the registry of systems has one, with the identifier
// under it (left out where the hosts are listed with their identifiers just above); by its identifier otherwise.
const props = withDefaults(defineProps<{ id: string | null | undefined; name?: string | null; withId?: boolean }>(), { name: null, withId: true })
const { t } = useI18n()
const { hostName } = useDirectory()
const known = computed(() => props.name || hostName(props.id))
</script>

<template>
  <NoValue v-if="!id" />
  <span v-else-if="isOrigin(id)"><code>{{ id }}</code> <span class="cell-sub">{{ t('common.page') }}</span></span>
  <span v-else-if="known" data-ref="host">
    {{ known }}
    <span v-if="withId" class="cell-sub"><CopyValue :value="id" :what="t('common.hostId')" short width="10rem" /></span>
  </span>
  <CopyValue v-else :value="id" :what="t('common.hostId')" short />
</template>
