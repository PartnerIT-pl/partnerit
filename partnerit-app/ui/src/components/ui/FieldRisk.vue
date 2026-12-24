<script setup lang="ts">
// The warning about what is typed, in a few words right above its field. Shown only in a short window (a small one at a
// large text size): there the whole warning, which stands above, scrolls out of view when the keyboard goes to the field.
// The field is described by the whole warning, so this line is for the eyes only.
import Icon from './Icon.vue'

defineProps<{ text: string }>()
</script>

<template>
  <span class="field-risk" aria-hidden="true"><Icon name="alert" /><span>{{ text }}</span></span>
</template>
