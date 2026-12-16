<script setup lang="ts">
// One form field, the same everywhere (forms/forms; the project's rule of forms, job-7qhx.13):
//   label, with "(optional)" when the field may stay empty: a field without it is required, and no field says so
//   hint    what to type, or what an empty field means: above the control, so it is read before typing
//   control the slot; it gets `describedby` and `invalid` to put on itself
//   error   under the control, next to its red border, with an icon and words
//   note    a reassurance ("never stored"), which nobody needs before typing: last and quiet
// Fields side by side stand in a `.field-row`: their labels, hints, controls and errors share the grid's lines, so the
// controls line up also when only one of them has a hint or an error (components.css).
// `hint` and `note` are slots where plain text is not enough (a code in the sentence, a `data-` hook).
import { computed, useSlots } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from './Icon.vue'

const props = defineProps<{
  id: string
  label: string
  optional?: boolean
  hint?: string | null
  error?: string | null
  note?: string | null
  labelTestid?: string
  errorTestid?: string
  /** The error appears on its own, not after the person moved on: it is read out at once. */
  errorAlert?: boolean
}>()
const { t } = useI18n()
const slots = useSlots()

const hasHint = computed(() => Boolean(props.hint || slots.hint))
const hasNote = computed(() => Boolean(props.note || slots.note))
const describedby = computed(
  () => [props.error && `${props.id}-error`, hasHint.value && `${props.id}-hint`, hasNote.value && `${props.id}-note`].filter(Boolean).join(' ') || undefined,
)
</script>

<template>
  <div class="field">
    <label :for="id" :data-testid="labelTestid">{{ label }}<span v-if="optional" class="field-optional">{{ ' ' }}{{ t('common.optional') }}</span></label>
    <p v-if="hasHint" :id="`${id}-hint`" class="field-hint"><slot name="hint">{{ hint }}</slot></p>
    <slot :describedby="describedby" :invalid="error ? true : undefined" />
    <p v-if="error" :id="`${id}-error`" class="field-error" :role="errorAlert ? 'alert' : undefined" :data-testid="errorTestid">
      <Icon name="alert" />
      <span>{{ error }}</span>
    </p>
    <p v-if="hasNote" :id="`${id}-note`" class="field-note"><slot name="note">{{ note }}</slot></p>
  </div>
</template>
