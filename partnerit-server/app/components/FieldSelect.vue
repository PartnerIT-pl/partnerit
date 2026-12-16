<script setup lang="ts">
// A labelled choice of one value. The first option is "any": an empty value, which leaves the filter out.
const model = defineModel<string>({ default: '' })
defineProps<{
  label: string
  name: string
  options: ReadonlyArray<{ value: string; label: string }>
  /** The words of the empty option; "Any" when not given. */
  any?: string
  /** What the choice covers, under the field. */
  hint?: string
  /** Columns of the filter form the field takes when its options are long. */
  span?: 2 | 3
}>()
const { t } = useI18n()
const id = useId()
</script>

<template>
  <div class="field" :class="span ? `span-${span}` : undefined">
    <label :for="id">{{ label }}</label>
    <select :id="id" v-model="model" class="input" :name="name" :aria-describedby="hint ? `${id}-hint` : undefined">
      <option value="">{{ any ?? t('filters.any') }}</option>
      <option v-for="option in options" :key="option.value" :value="option.value">{{ option.label }}</option>
      <!-- A value from the address that is not among the options stays selected, so the form does not silently drop it. -->
      <option v-if="model && !options.some((option) => option.value === model)" :value="model">{{ model }}</option>
    </select>
    <span v-if="hint" :id="`${id}-hint`" class="field-hint">{{ hint }}</span>
  </div>
</template>
