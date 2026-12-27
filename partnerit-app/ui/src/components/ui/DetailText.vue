<script setup lang="ts">
// The English detail of a failure ("Technical details"), with addresses, paths and file names in it. A line that ends at a
// hyphen of a name reads as if the hyphen were added there, or were not a part of it, so a name goes to the next line
// whole and an address breaks after its slashes. The breaks are places in the markup, not characters: a copy has the text
// as it was written. Only a part longer than a line still breaks inside.
import { computed } from 'vue'

const props = defineProps<{ text: string | null | undefined }>()
const parts = computed(() =>
  (props.text ?? '').split(/(\s+)/).flatMap((word) => (/[-/]/.test(word) ? (word.match(/\/*[^/]+\/*|\/+/g) ?? []).map((text) => ({ text, whole: true })) : word ? [{ text: word, whole: false }] : [])),
)
</script>

<template><template v-for="(p, i) in parts" :key="i"><span v-if="p.whole" class="whole">{{ p.text }}</span><template v-else>{{ p.text }}</template></template></template>
