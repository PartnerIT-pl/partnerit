<script setup lang="ts">
// A directory path on one line (ui-atoms/single-line-overflow). The path is split in the markup, never cut in script:
// the directories before the last one give way first and end in an ellipsis, the last directory (what tells two
// launches apart) stays whole as long as there is room. Copying, searching and a screen reader get the whole path;
// the place that shows it gives the whole path a second route (a tooltip here, the full path in the sessions panel).
import { computed } from 'vue'

const props = defineProps<{ path: string }>()
const parts = computed(() => {
  const trimmed = props.path.length > 1 ? props.path.replace(/\/+$/, '') : props.path
  const cut = trimmed.lastIndexOf('/') + 1
  return cut > 0 && cut < trimmed.length ? { stem: trimmed.slice(0, cut), leaf: trimmed.slice(cut) } : { stem: '', leaf: trimmed }
})
</script>

<template>
  <code class="path"><span v-if="parts.stem" class="path-stem" :data-long="parts.stem.length > 3">{{ parts.stem }}</span><span class="path-leaf">{{ parts.leaf }}</span></code>
</template>
