<script setup lang="ts">
// A system as a row names it: by its name when the row or the registry of systems has one (then it links to the
// system's knowledge), with the identifier under it to copy or to filter by; by its identifier alone otherwise. The long
// lists leave the identifier line out (`with-id="false"`): it made every row twice as tall, and the link leads to the
// system's page, which shows the identifier; the detail pages keep it.
// Nothing is invented in place of a missing name. `name` null is the server's own answer for this
// row: it has no name, or none this reader may see. The row then says so, so the start of an identifier is not read as a name. Without `name` (undefined) only the page's directory
// was asked, which holds a part of the systems and may not have loaded: the identifier stands alone.
const props = withDefaults(defineProps<{ id: string | null | undefined; name?: string | null; link?: boolean; withId?: boolean }>(), { name: undefined, link: true, withId: true })
const { t } = useI18n()
const { systemWords } = useDirectory()
const known = computed(() => systemWords(props.id, props.name))
</script>

<template>
  <NoValue v-if="!id" />
  <span v-else-if="isOrigin(id)"><code>{{ id }}</code> <span class="cell-sub">{{ t('common.page') }}</span></span>
  <span v-else-if="id === UNASSIGNED_SYSTEM" class="muted">{{ t('knowledge.unassigned') }}</span>
  <span v-else-if="known" data-ref="system">
    <NuxtLink v-if="link" :to="`/knowledge/${segment(id)}`">{{ known }}</NuxtLink>
    <template v-else>{{ known }}</template>
    <span v-if="withId" class="cell-sub"><CopyValue :value="id" :what="t('common.systemId')" short width="10rem" /></span>
  </span>
  <span v-else-if="name === null"><span class="muted">{{ t('common.nameNotKnown') }}</span><span class="cell-sub"><CopyValue :value="id" :what="t('common.systemId')" short /></span></span>
  <CopyValue v-else :value="id" :what="t('common.systemId')" short />
</template>
