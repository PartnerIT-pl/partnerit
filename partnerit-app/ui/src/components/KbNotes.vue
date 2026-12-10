<script setup lang="ts">
// The notes of the shown system or host (kb_notes), oldest first, as the knowledge base keeps them: an observation (what
// was seen, and how) is told apart from a conclusion (what was inferred, and from what) by a word and an icon, not by
// colour alone. Each note says who wrote it (a person, or an agent as its CLI and a short conversation id), when, what
// it refers to, and whether it came from another station through the server. A detected secret arrives as its marker.
//
// A host's notes belong to a system (or to none, when written while the host had no system). A host in several
// systems, or with notes of more than one kind of place, shows them in groups under a heading per system, in the
// order the host joined its systems, then those written before it had one. Notes of a system the host has left are
// not sent: they stay stored and show again when it returns.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Note } from '../kb-api'
import { hostRow, kb, systemRow } from '../kb'
import { authorText, kbErrorText, shortId, when } from '../kb-text'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te } = useI18n()

function origin(n: Note): string {
  const o = n.origin!
  const at = when(o.imported_at)
  return o.device ? t('kb.notes.importedFrom', { device: shortId(o.device), time: at }) : t('kb.notes.imported', { time: at })
}

const host = computed(() => (kb.selected?.kind === 'host' ? hostRow(kb.selected.id) : undefined))

interface Group {
  key: string
  system: string | null
  title: string
  notes: Note[]
}

/** The notes by the place they belong to: the host's systems in placement order, then the unplaced ones. */
const groups = computed<Group[]>(() => {
  const notes = kb.notes?.notes ?? []
  const by = new Map<string | null, Note[]>()
  for (const n of notes) by.set(n.system_id ?? null, [...(by.get(n.system_id ?? null) ?? []), n])
  const order: (string | null)[] = [...(host.value?.system_ids ?? []), null]
  const keys = [...order.filter((k) => by.has(k)), ...[...by.keys()].filter((k) => !order.includes(k))]
  return keys.map((k) => ({
    key: k ?? 'none',
    system: k,
    title: k ? t('kb.notes.inSystem', { system: systemRow(k)?.name ?? shortId(k) }) : t('kb.notes.unplaced'),
    notes: by.get(k)!,
  }))
})
/** Headings only where they tell something: a host in several systems, or notes of more than one place. */
const grouped = computed(() => Boolean(host.value) && ((host.value?.system_ids.length ?? 0) > 1 || groups.value.length > 1))
</script>

<template>
  <LoadingState v-if="kb.detailLoading && !kb.notes" :label="t('common.loading')" />
  <p v-else-if="kb.notesProblem" class="message" data-tone="danger" data-testid="kb-notes-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.notesProblem) }}</span></p>
  <EmptyState v-else-if="kb.notes && !kb.notes.notes.length" icon="list" testid="kb-notes-none">
    {{ t('kb.notes.none') }}
    <template #hint>{{ t(host?.system_ids.length ? 'kb.notes.noneHintHost' : 'kb.notes.noneHint') }}</template>
  </EmptyState>
  <template v-else-if="kb.notes">
    <section
      v-for="g in groups"
      :key="g.key"
      class="kb-note-group"
      data-testid="kb-note-group"
      :data-system="g.system ?? ''"
      :aria-labelledby="grouped ? `kb-notes-${g.key}` : undefined"
    >
      <h4 v-if="grouped" :id="`kb-notes-${g.key}`" class="kb-note-group-title">{{ g.title }} <span class="muted">{{ g.notes.length }}</span></h4>
      <ol class="kb-notes">
        <li v-for="n in g.notes" :key="n.id" class="kb-note" data-testid="kb-note" :data-kind="n.kind" :data-system="n.system_id ?? ''">
          <p class="kb-note-head">
            <StatusBadge :tone="n.kind === 'conclusion' ? 'info' : 'neutral'" :icon="n.kind === 'conclusion' ? 'bulb' : 'eye'" data-testid="kb-note-kind">{{ t(`kb.notes.kind.${n.kind}`) }}</StatusBadge>
            <span data-testid="kb-note-author">{{ authorText(t, te, n.author) }}</span>
            <span class="muted">{{ when(n.created_at) }}</span>
          </p>
          <p class="kb-note-text">{{ n.text }}</p>
          <p v-if="n.basis" class="kb-note-basis"><span class="muted">{{ t(`kb.notes.basis.${n.kind}`) }}</span> {{ n.basis }}</p>
          <p v-if="n.refs.length" class="kb-note-refs"><span class="muted">{{ t('kb.notes.refs') }}</span> <code v-for="r in n.refs" :key="r">{{ r }}</code></p>
          <p v-if="n.origin" class="kb-note-origin muted" data-testid="kb-note-origin"><Icon name="cloud" />{{ origin(n) }}</p>
          <p v-if="n.redacted" class="kb-note-origin muted"><Icon name="key" />{{ t('kb.notes.redacted', { n: n.redacted }) }}</p>
        </li>
      </ol>
    </section>
  </template>
</template>
