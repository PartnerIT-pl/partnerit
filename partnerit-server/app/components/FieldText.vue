<script setup lang="ts">
// A labelled one-line field: the label above, an optional hint under it that stays visible, both tied to the input.
const model = defineModel<string>({ default: '' })
defineProps<{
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
</script>

<template>
  <div class="field" :class="span ? `span-${span}` : undefined">
    <label :for="id">{{ label }}</label>
    <input
      :id="id"
      v-model="model"
      class="input"
      :class="{ mono }"
      :type="type ?? 'text'"
      :name="name"
      :list="suggestions?.length ? `${id}-list` : undefined"
      :aria-describedby="hint ? `${id}-hint` : undefined"
      autocomplete="off"
      autocapitalize="none"
      autocorrect="off"
      spellcheck="false"
      enterkeyhint="search"
    />
    <datalist v-if="suggestions?.length" :id="`${id}-list`">
      <option v-for="suggestion in suggestions" :key="suggestion.value" :value="suggestion.value">{{ suggestion.label }}</option>
    </datalist>
    <span v-if="hint" :id="`${id}-hint`" class="field-hint">{{ hint }}</span>
  </div>
</template>
