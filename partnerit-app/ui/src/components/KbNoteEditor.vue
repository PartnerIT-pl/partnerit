<script setup lang="ts">
// The form of one of the person's own notes, in place of the note or above the list (KbNotes.vue). The draft is kept in
// `kb.noteDraft` (kb.ts), so a look at another item, or closing the view, does not lose the text.
//
// forms/forms: the text first, then, only for a host in several systems, the system the note belongs to; what kind of
// note it is and what it rests on are short and stay in view, since agents weigh a note by them. Ctrl+Enter saves.
// Refusals stand at what they are about: a detected secret and a missing system at their fields. When another device
// changed the note meanwhile, the form shows that version under the person's text and lets them choose.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Note } from '../kb-api'
import { discardNote, kb, loadDetail, rebaseNote, saveNote, systemRow } from '../kb'
import { kbErrorText, shortId } from '../kb-text'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'

const emit = defineEmits<{ closed: [saved: boolean] }>()
const { t, te } = useI18n()
const form = ref<HTMLFormElement | null>(null)
/** The draft of this opening; the form goes when it does. */
const d = kb.noteDraft!
const KINDS: Note['kind'][] = ['observation', 'conclusion']
/** The sentences next to a field that is not filled in yet (found out on Save). */
const missing = ref<{ text: string | null; system: string | null }>({ text: null, system: null })

const code = computed(() => d.problem?.code ?? null)
const textError = computed(() => missing.value.text ?? (code.value === 'kb_note_secret' || code.value === 'kb_invalid' ? (code.value === 'kb_invalid' ? t('kb.notes.tooLong') : kbErrorText(t, te, d.problem!)) : null))
const systemError = computed(() => missing.value.system ?? (code.value === 'kb_note_system_required' || code.value === 'kb_note_not_in_system' ? kbErrorText(t, te, d.problem!) : null))
const changed = computed(() => code.value === 'kb_note_changed')
const stored = computed(() => kb.notes?.notes.find((n) => n.id === d.noteId)?.text ?? null)
const problem = computed(() => (d.problem && !textError.value && !systemError.value && !changed.value ? kbErrorText(t, te, d.problem) : null))

async function save(): Promise<void> {
  if (d.saving) return
  missing.value = { text: d.text.trim() ? null : t('kb.notes.textNeeded'), system: d.systems.length && !d.system ? t('kb.notes.systemNeeded') : null }
  if (!missing.value.text && !missing.value.system) {
    if (await saveNote()) return emit('closed', true)
    // The version of another device is read, so it stands next to the person's text.
    if (changed.value) await loadDetail()
  }
  await nextTick()
  // The safe answer has the keyboard: replacing another device's text is the person's own press.
  form.value?.querySelector<HTMLElement>(changed.value ? '[data-testid=kb-note-cancel]' : '[aria-invalid=true]')?.focus()
}
async function overwrite(): Promise<void> {
  await rebaseNote()
  await save()
}
function cancel(): void {
  discardNote()
  emit('closed', false)
}
</script>

<template>
  <form ref="form" class="kb-note-form" novalidate data-testid="kb-note-form" :data-note="d.noteId ?? 'new'" @submit.prevent="save()" @keydown.ctrl.enter.prevent="save()">
    <FormField id="kb-note-text" :label="d.noteId ? t('kb.notes.field.textEdit') : t('kb.notes.field.text')" :error="textError" error-testid="kb-note-text-error">
      <template #default="{ describedby, invalid }">
        <textarea id="kb-note-text" v-model="d.text" class="input" rows="4" name="note" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="kb-note-text" @input="missing.text = null"></textarea>
      </template>
    </FormField>
    <FormField v-if="d.systems.length" id="kb-note-system" :label="t('kb.notes.field.system')" :hint="t('kb.notes.field.systemHint')" :error="systemError" error-testid="kb-note-system-error">
      <template #default="{ describedby, invalid }">
        <span class="select-wrap">
          <select id="kb-note-system" v-model="d.system" class="input" name="note-system" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="kb-note-system" @change="missing.system = null">
            <option :value="null" disabled>{{ t('registry.dialog.field.systemChoose') }}</option>
            <option v-for="id in d.systems" :key="id" :value="id">{{ systemRow(id)?.name ?? shortId(id) }}</option>
          </select>
          <Icon name="chevronDown" />
        </span>
      </template>
    </FormField>
    <fieldset class="choice-list kb-note-kinds">
      <legend>{{ t('kb.notes.field.kind') }}</legend>
      <label v-for="k in KINDS" :key="k" class="choice">
        <input v-model="d.kind" type="radio" name="note-kind" :value="k" data-testid="kb-note-kind-choice" :data-kind="k" />
        <span>{{ t(`kb.notes.field.${k}`) }}</span>
      </label>
    </fieldset>
    <FormField id="kb-note-basis" :label="t(`kb.notes.field.basis.${d.kind}`)" optional>
      <template #default="{ describedby }">
        <input id="kb-note-basis" v-model="d.basis" class="input" type="text" name="note-basis" autocomplete="off" :aria-describedby="describedby" data-testid="kb-note-basis" />
      </template>
    </FormField>
    <div v-if="changed" class="message" data-tone="warning" role="alert" data-testid="kb-note-conflict">
      <Icon name="alert" />
      <div class="stack">
        <p>{{ t('kb.notes.changedElsewhere') }}</p>
        <blockquote v-if="stored !== null" class="kb-note-stored" data-testid="kb-note-stored">{{ stored }}</blockquote>
      </div>
    </div>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="kb-note-refused"><Icon name="alert" /><span>{{ problem }}</span></p>
    <div class="actions">
      <button v-if="!changed" type="submit" class="btn btn-primary" :aria-disabled="d.saving" data-testid="kb-note-save">{{ t('kb.notes.save') }}</button>
      <button type="button" class="btn" data-testid="kb-note-cancel" @click="cancel()">{{ changed ? t('kb.notes.takeStored') : t('kb.notes.cancel') }}</button>
      <button v-if="changed" type="button" class="btn" :aria-disabled="d.saving" data-testid="kb-note-overwrite" @click="overwrite()">{{ t('kb.notes.overwrite') }}</button>
    </div>
  </form>
</template>
