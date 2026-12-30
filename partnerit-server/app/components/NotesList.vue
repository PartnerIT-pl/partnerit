<script setup lang="ts">
// The notes of a document: what a person or an agent observed or concluded, on what basis, and what it refers to.
// An agent may have written it, so FactValue, PlainText and AuthorName draw the texts and the author: a character that is not seen stands as its code.
import type { Note } from '~/utils/api-types'

defineProps<{ notes: Note[]; empty: string }>()
const { t } = useI18n()
const label = useLabel()
</script>

<template>
  <p v-if="!notes.length" class="muted">{{ empty }}</p>
  <ul v-else class="notes">
    <!-- Two accounts may each have a note under one identifier, so the place in the list is the key. -->
    <li v-for="(note, i) in notes" :key="i" class="panel">
      <p class="note-head">
        <span class="tag">{{ note.kind ? label('knowledge.noteKind', note.kind) : t('knowledge.note') }}</span>
        <AuthorName v-if="note.author" :author="note.author" />
        <span class="muted"><TimeUtc :value="note.created_at" minutes zone /></span>
      </p>
      <p v-if="note.text"><FactValue :value="note.text" /></p>
      <p v-else class="muted">{{ t('knowledge.noteWithoutText') }}</p>
      <dl v-if="note.basis || note.refs?.length" class="note-facts">
        <template v-if="note.basis">
          <dt>{{ t('knowledge.basis') }}</dt>
          <dd><FactValue :value="note.basis" /></dd>
        </template>
        <template v-if="note.refs?.length">
          <dt>{{ t('knowledge.refs') }}</dt>
          <dd><span class="tags"><code v-for="ref in note.refs" :key="ref" class="tag" dir="ltr"><PlainText :text="ref" /></code></span></dd>
        </template>
      </dl>
    </li>
  </ul>
</template>
