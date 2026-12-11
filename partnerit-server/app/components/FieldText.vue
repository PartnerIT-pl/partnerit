<script setup lang="ts">
// A labelled one-line field: the label above, an optional hint under it that stays visible, both tied to the input.
const model = defineModel<string>({ default: '' })
const props = defineProps<{
  label: string
  name: string
  type?: 'text' | 'date' | 'search' | 'number' | 'email'
  hint?: string
  /** The value is an identifier, a rule or a hash: monospace, never corrected or capitalised by the keyboard. */
  mono?: boolean
  /** Known values offered while typing (the field still takes any value). */
  suggestions?: ReadonlyArray<{ value: string; label: string }>
  /** Columns of the filter form the field takes when its values or its hint are long. */
  span?: 2 | 3
}>()
const id = useId()
const { t } = useI18n()
// A date is typed as YYYY-MM-DD, the form the server reads. The browser's own date field would
// show its placeholder and its order of day, month and year in the browser's language, whatever the page's language
// is (job-22h); a text field with the format named under it reads the same in both languages.
const isDate = computed(() => props.type === 'date')
const inputType = computed(() => (isDate.value ? 'text' : (props.type ?? 'text')))
const hintText = computed(() => props.hint ?? (isDate.value ? t('filters.dateFormat') : undefined))
</script>

<template>
  <div class="field" :class="span ? `span-${span}` : undefined">
    <label :for="id">{{ label }}</label>
    <input
      :id="id"
      v-model="model"
      class="input"
      :class="{ mono }"
      :type="inputType"
      :name="name"
      :list="suggestions?.length ? `${id}-list` : undefined"
      :aria-describedby="hintText ? `${id}-hint` : undefined"
      autocomplete="off"
      autocapitalize="none"
      autocorrect="off"
      spellcheck="false"
      enterkeyhint="search"
    />
    <datalist v-if="suggestions?.length" :id="`${id}-list`">
      <option v-for="suggestion in suggestions" :key="suggestion.value" :value="suggestion.value">{{ suggestion.label }}</option>
    </datalist>
    <span v-if="hintText" :id="`${id}-hint`" class="field-hint">{{ hintText }}</span>
  </div>
</template>
