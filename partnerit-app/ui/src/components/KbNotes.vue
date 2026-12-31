<script setup lang="ts">
// The notes of the shown item (kb_notes), the newest first: what happened last is what a person opens the page for. An
// observation (what was seen, and how) is told apart from a conclusion (what was inferred, and from what) by a word and
// an icon, not by colour alone. Each note says who wrote it (a person, or an agent as its CLI and a short conversation
// id), when, what it refers to, and whether it came from another station through the server. A detected secret arrives
// as its marker, set apart as in the facts (KbMarkedText.vue).
//
// A host's note belongs to one of its systems (or to none, when written while the host had none). Where the item has
// notes of more than one place, or the host is in several systems, each note names its system. Notes of a system the
// host has left are not sent: they stay stored and show again when it returns.
//
// The person adds a note here, and changes and deletes their own (KbNoteEditor.vue, the form in place of the note).
// One note is written at a time, so no text is lost by starting another. A
// deletion reaches every device, so it asks first, in the note's own place, with the keyboard on the safe answer.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Note } from '../kb-api'
import { deleteNote, discardNote, hostRow, kb, otherDraft, sameTarget, selectTarget, startNote, systemRow } from '../kb'
import { authorText, kbErrorText, shortId, when } from '../kb-text'
import { announce } from '../notify'
import { hostName } from '../registry'
import KbMarkedText from './KbMarkedText.vue'
import KbNoteEditor from './KbNoteEditor.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import RowMenu, { type RowAction } from './ui/RowMenu.vue'
import StatusBadge from './ui/StatusBadge.vue'

const { t, te } = useI18n()
/** So many of the newest notes are shown at once; the rest on request. */
const FIRST = 3
const all = ref(false)
const root = ref<HTMLElement | null>(null)
const deleting = ref<string | null>(null)
const busy = ref(false)

watch(
  () => kb.selected?.id,
  () => {
    all.value = false
    deleting.value = null
  },
)

const host = computed(() => (kb.selected?.kind === 'host' ? hostRow(kb.selected.id) : undefined))
const notes = computed(() => [...(kb.notes?.notes ?? [])].sort((a, b) => (b.edited_at ?? b.created_at).localeCompare(a.edited_at ?? a.created_at)))
const listed = computed(() => (all.value ? notes.value : notes.value.slice(0, FIRST)))
const placed = computed(() => Boolean(host.value) && ((host.value?.system_ids.length ?? 0) > 1 || new Set(notes.value.map((n) => n.system_id ?? '')).size > 1))
const placeText = (n: Note) => (n.system_id ? t('kb.notes.inSystem', { system: systemRow(n.system_id)?.name ?? shortId(n.system_id) }) : t('kb.notes.unplaced'))
/** The note being written about this item: a new one (`noteId` null) stands above the list, a change in its note's place. */
const draft = computed(() => (kb.noteDraft && sameTarget(kb.noteDraft.target, kb.selected) ? kb.noteDraft : null))
const other = computed(() => otherDraft())
const otherName = computed(() => {
  const d = other.value
  if (!d) return ''
  const h = d.target.kind === 'host' ? hostRow(d.target.id) : undefined
  return h ? hostName(h) : (systemRow(d.target.id)?.name ?? shortId(d.target.id))
})

function origin(n: Note): string {
  const o = n.origin!
  const at = when(o.imported_at)
  return o.device ? t('kb.notes.importedFrom', { device: shortId(o.device), time: at }) : t('kb.notes.imported', { time: at })
}

const focusIn = (selector: string) => nextTick(() => root.value?.querySelector<HTMLElement>(selector)?.focus())

const actionsOf = (n: Note): RowAction[] => [
  { label: t('kb.notes.edit'), icon: 'sliders', testid: 'kb-note-edit', run: () => edit(n) },
  { label: t('kb.notes.delete'), icon: 'trash', testid: 'kb-note-delete', apart: true, run: () => ask(n) },
]
function add(): void {
  startNote()
  void focusIn('[data-testid=kb-note-text]')
}
function edit(n: Note): void {
  deleting.value = null
  startNote(n)
  void focusIn('[data-testid=kb-note-text]')
}
function ask(n: Note): void {
  kb.noteProblem = null
  deleting.value = n.id
  void focusIn('[data-testid=kb-note-delete-cancel]')
}
function keep(n: Note): void {
  deleting.value = null
  void focusIn(`[data-testid=kb-note][data-id="${n.id}"] [aria-haspopup=menu]`)
}
async function remove(n: Note): Promise<void> {
  if (busy.value) return
  busy.value = true
  const done = await deleteNote(n)
  busy.value = false
  deleting.value = null
  if (done) announce(t('kb.notes.deleted'))
  void focusIn('[data-testid=kb-note-add]')
}
/** The editor has closed: what it stored is announced, and the keyboard goes to the button that opened it. */
function closed(saved: boolean): void {
  if (saved) announce(t('kb.notes.saved'))
  void focusIn('[data-testid=kb-note-add]')
}
function goToDraft(): void {
  const d = other.value
  if (d) selectTarget(d.target, d.system)
  void focusIn('[data-testid=kb-note-text]')
}
</script>

<template>
  <section ref="root" class="kb-part kb-notes-part" aria-labelledby="kb-notes-title" data-testid="kb-notes" :data-count="notes.length">
    <div class="kb-part-head">
      <h4 id="kb-notes-title" class="kb-section-title">{{ t('kb.notes.title') }} <span v-if="kb.notes" class="muted">{{ notes.length }}</span></h4>
      <button v-if="!draft && !other" type="button" class="btn btn-sm" data-testid="kb-note-add" @click="add()"><Icon name="plus" />{{ t('kb.notes.add') }}</button>
    </div>
    <p v-if="other" class="message" data-tone="info" data-testid="kb-note-elsewhere">
      <Icon name="info" />
      <span>{{ t('kb.notes.elsewhere', { name: otherName }) }}</span>
      <span class="actions">
        <button type="button" class="btn btn-sm" data-testid="kb-note-elsewhere-go" @click="goToDraft()">{{ t('kb.notes.elsewhereGo') }}</button>
        <button type="button" class="btn btn-sm" data-testid="kb-note-elsewhere-drop" @click="discardNote()">{{ t('kb.notes.discard') }}</button>
      </span>
    </p>
    <KbNoteEditor v-if="draft && !draft.noteId" @closed="closed" />
    <LoadingState v-if="kb.detailLoading && !kb.notes" :label="t('common.loading')" />
    <p v-else-if="kb.notesProblem" class="message" data-tone="danger" data-testid="kb-notes-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.notesProblem) }}</span></p>
    <p v-else-if="kb.notes && !notes.length && !draft" class="field-hint" data-testid="kb-notes-none">{{ t('kb.notes.none') }}</p>
    <p v-if="kb.noteProblem" class="message" data-tone="danger" role="alert" data-testid="kb-note-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.noteProblem) }}</span></p>
    <ol v-if="notes.length" class="kb-notes">
      <li v-for="n in listed" :key="n.id" class="kb-note" data-testid="kb-note" :data-id="n.id" :data-kind="n.kind" :data-own="n.own || undefined" :data-system="n.system_id ?? ''">
        <KbNoteEditor v-if="draft?.noteId === n.id" @closed="closed" />
        <template v-else>
          <div class="kb-note-head">
            <StatusBadge :tone="n.kind === 'conclusion' ? 'info' : 'neutral'" :icon="n.kind === 'conclusion' ? 'bulb' : 'eye'" data-testid="kb-note-kind">{{ t(`kb.notes.kind.${n.kind}`) }}</StatusBadge>
            <span data-testid="kb-note-author">{{ n.own ? t('kb.notes.you') : authorText(t, te, n.author) }}</span>
            <span class="muted">{{ when(n.created_at) }}</span>
            <span v-if="n.edited_at" class="muted" data-testid="kb-note-edited">{{ t('kb.notes.edited', { time: when(n.edited_at) }) }}</span>
            <span v-if="placed" class="muted" data-testid="kb-note-place">{{ placeText(n) }}</span>
            <RowMenu v-if="n.own && deleting !== n.id && !draft && !other" :of="t('kb.notes.yours', { time: when(n.created_at) })" :actions="actionsOf(n)" testid="kb-note-menu" />
          </div>
          <p class="kb-note-text"><KbMarkedText :text="n.text" /></p>
          <p v-if="n.basis" class="kb-note-basis"><span class="muted">{{ t(`kb.notes.basis.${n.kind}`) }}</span> <KbMarkedText :text="n.basis" /></p>
          <p v-if="n.refs.length" class="kb-note-refs"><span class="muted">{{ t('kb.notes.refs') }}</span> <code v-for="r in n.refs" :key="r">{{ r }}</code></p>
          <p v-if="n.origin" class="kb-note-origin muted" data-testid="kb-note-origin"><Icon name="cloud" />{{ origin(n) }}</p>
          <p v-if="n.redacted" class="kb-note-origin muted"><Icon name="key" />{{ t('kb.notes.redacted', { n: n.redacted }) }}</p>
          <div v-if="deleting === n.id" class="message kb-note-ask" data-tone="warning" role="group" :aria-label="t('kb.notes.deleteAsk')" data-testid="kb-note-ask" @keydown.escape.prevent.stop="keep(n)">
            <Icon name="alert" />
            <span>{{ t('kb.notes.deleteAsk') }}</span>
            <span class="actions">
              <button type="button" class="btn btn-sm" data-testid="kb-note-delete-cancel" @click="keep(n)">{{ t('kb.notes.keep') }}</button>
              <button type="button" class="btn btn-sm btn-danger" :aria-disabled="busy" data-testid="kb-note-delete-ok" @click="remove(n)">{{ t('kb.notes.deleteOk') }}</button>
            </span>
          </div>
        </template>
      </li>
    </ol>
    <button v-if="notes.length > FIRST" type="button" class="btn btn-sm btn-quiet kb-more" :aria-expanded="all" data-testid="kb-notes-all" @click="all = !all">
      {{ all ? t('kb.notes.fewer') : t('kb.notes.all', { n: notes.length }) }}
    </button>
  </section>
</template>
