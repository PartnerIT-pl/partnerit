<script setup lang="ts">
// Every fact behind one access entry, opened in place: the field, its value, who or what gave it and when, and which of them won.
import type { AccessEntry } from '~/utils/api-types'

const props = defineProps<{ entry: AccessEntry }>()
const { t, n } = useI18n()
/** A source's value counts as the winner of its field when it is the first one listed for that field. */
const winners = computed(() => new Set(props.entry.sources.filter((s, i, all) => all.findIndex((o) => o.field === s.field) === i).map((s) => s.fact_id)))
/** "Used in a connection" is said of a machine; the context of a cluster is read and checked by the core. */
const kindOf = (kind: string, author: string | null) => (kind === 'agent' && authorOf(author ?? '').kind === 'relayed' ? t('knowledge.recordedBy.relayed') : props.entry.binding && (kind === 'connection' || kind === 'configuration') ? t('knowledge.ways.byCore') : t(`knowledge.access.kind.${kind}`))
</script>

<template>
  <details class="disclosure">
    <summary>{{ t('knowledge.access.sourcesCount', { n: n(entry.sources.length) }) }}</summary>
    <ul class="plain-list">
      <li v-for="source in entry.sources" :key="source.fact_id">
        <code>{{ source.field }}</code> <FactValue :value="source.value" :cleared="source.value === ''" />
        <span class="cell-sub">
          {{ kindOf(source.kind, source.author) }}<template v-if="source.kind === 'agent' && source.author && authorOf(source.author).kind === 'agent'"> (<AuthorName :author="source.author" />)</template>,
          <TimeUtc :value="source.date" minutes />
          <template v-if="winners.has(source.fact_id)">, {{ t('knowledge.access.wins') }}</template>
          <template v-if="source.gone_at">, {{ t('knowledge.access.outdated', { when: utcTime(source.gone_at, false) }) }}</template>
        </span>
        <span v-if="source.basis" class="cell-sub"><CommandText :text="source.basis" prose /></span>
      </li>
    </ul>
  </details>
</template>
