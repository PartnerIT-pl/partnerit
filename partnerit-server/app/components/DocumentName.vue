<script setup lang="ts">
// What a document is, in words, from its identifier: the description of a system, of a host (by the host's machine
// name when the registry has one) or of an area. A host without a name is shown by its identifier.
const props = defineProps<{ id: string }>()
const { t } = useI18n()
const { hostName, systemName } = useDirectory()
const subject = computed(() => documentSubject(props.id))
const name = computed(() => (subject.value.kind === 'host' ? hostName(subject.value.id) : subject.value.kind === 'system' ? systemName(subject.value.id) : null))
</script>

<template>
  <span v-if="subject.kind === 'other'"><code>{{ id }}</code></span>
  <span v-else-if="name">{{ t(`knowledge.documentOf.${subject.kind}`) }}: {{ name }}</span>
  <span v-else-if="subject.kind === 'system'">{{ t('knowledge.documentOf.system') }}</span>
  <span v-else>{{ t(`knowledge.documentOf.${subject.kind}`) }}: <code>{{ subject.id }}</code></span>
</template>
