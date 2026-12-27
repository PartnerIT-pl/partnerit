<script setup lang="ts">
// The value of a fact as the station read it: text, a number, yes or no, or a list of texts. The text comes from other
// systems and agents: a character that is not seen stands as its code. The server stores no other shape; one that comes all
// the same (a later version) is shown whole, as JSON, with a note, rather than as an empty cell. `cleared`: a person emptied
// this field of a way in, which is not the same as a value nobody recorded.
import { blockPieces } from '~/utils/excerpt-lines'
import { isFactValue } from '~/utils/fact-text'

const props = defineProps<{ value: unknown; cleared?: boolean }>()
const { t } = useI18n()
const odd = computed(() => (isFactValue(props.value) ? null : JSON.stringify(props.value)))
</script>

<template>
  <span v-if="cleared" class="muted">{{ t('knowledge.valueCleared') }}</span>
  <NoValue v-else-if="value === null || value === undefined || value === ''" />
  <template v-else-if="odd !== null">
    <code class="fact-value" dir="ltr"><PlainText :text="odd" /></code>
    <span class="cell-sub">{{ t('knowledge.valueOdd') }}</span>
  </template>
  <ul v-else-if="Array.isArray(value)" class="plain-list">
    <li v-for="(item, index) in value" :key="index"><bdi class="fact-value"><PlainText :pieces="blockPieces(item)" /></bdi></li>
    <li v-if="!value.length"><NoValue /></li>
  </ul>
  <span v-else-if="typeof value === 'boolean'">{{ value ? t('common.yes') : t('common.no') }}</span>
  <bdi v-else class="fact-value"><PlainText :pieces="blockPieces(String(value))" /></bdi>
</template>
