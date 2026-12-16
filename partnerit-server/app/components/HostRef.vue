<script setup lang="ts">
// A host as a row names it: by its machine name when the row or the registry of systems has one, with the identifier
// under it (left out where the hosts are listed with their identifiers just above); by its identifier otherwise. The host
// of a row may be a cluster or a cloud account: then it has its icon and leads to its own page.
const props = withDefaults(defineProps<{ id: string | null | undefined; name?: string | null; withId?: boolean; kind?: string | null }>(), { name: null, withId: true, kind: null })
const { t } = useI18n()
const { hostName, targetKind } = useDirectory()
/** `cluster` or `cloud_account`, from the row or from the registry of systems. */
const target = computed(() => (props.kind ? (props.kind === 'host' ? null : props.kind) : targetKind(props.id)))
const known = computed(() => props.name || hostName(props.id))
</script>

<template>
  <NoValue v-if="!id" />
  <span v-else-if="isOrigin(id)"><code>{{ id }}</code> <span class="cell-sub">{{ t('common.page') }}</span></span>
  <RecordRef v-else-if="target" :id="id" :kind="target" :name="known" />
  <span v-else-if="known" data-ref="host">
    {{ known }}
    <span v-if="withId" class="cell-sub"><CopyValue :value="id" :what="t('common.hostId')" short width="10rem" /></span>
  </span>
  <CopyValue v-else :value="id" :what="t('common.hostId')" short />
</template>
