<script setup lang="ts">
// Who wrote a note or a fact, in words (authorOf in app/utils/knowledge.ts): the agent by its program, a person as one, and what a
// device passed on as that. `uploadedBy` names the person where the row carries the account; the identifiers behind the words
// are no names, so they are not printed.
import type { Named } from '~/utils/api-types'

const props = defineProps<{ author: string; uploadedBy?: Named | null }>()
const { t, te } = useI18n()
const who = computed(() => authorOf(props.author))
/** A program the pages know by its usual name; another one as the core sent it. */
const program = computed(() => (te(`knowledge.agentCli.${who.value.name}`) ? t(`knowledge.agentCli.${who.value.name}`) : who.value.name))
</script>

<template>
  <NamedRef v-if="who.kind === 'person' && uploadedBy" :value="uploadedBy" :what="t('common.userId')" />
  <span v-else-if="who.kind === 'person'">{{ t('knowledge.author.person') }}</span>
  <span v-else-if="who.kind === 'relayed'">{{ t('knowledge.author.relayed') }}</span>
  <bdi v-else><PlainText :text="program" /></bdi>
</template>
