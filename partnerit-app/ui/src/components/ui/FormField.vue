<script setup lang="ts">
// A labelled form control (forms/forms): the label above, a hint and an error below, both tied to the control with
// aria-describedby; the error has an icon and words, not only a red border. The control is the slot; it receives
// `describedby` and `invalid` to put on itself.
import { computed } from 'vue'
import Icon from './Icon.vue'

const props = defineProps<{ id: string; label: string; hint?: string | null; error?: string | null; errorTestid?: string }>()

const hintId = computed(() => `${props.id}-hint`)
const errorId = computed(() => `${props.id}-error`)
const describedby = computed(() => [props.error ? errorId.value : '', props.hint ? hintId.value : ''].filter(Boolean).join(' ') || undefined)
</script>

<template>
  <div class="field">
    <label :for="id">{{ label }}</label>
    <slot :describedby="describedby" :invalid="error ? true : undefined" />
    <p v-if="error" :id="errorId" class="field-error" :data-testid="errorTestid">
      <Icon name="alert" />
      <span>{{ error }}</span>
    </p>
    <p v-if="hint" :id="hintId" class="field-hint">{{ hint }}</p>
  </div>
</template>
