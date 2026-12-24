<script setup lang="ts">
// A record as the station wrote it, shown as indented JSON. Long lines scroll inside the block, so the block can take
// the keyboard focus and is named for a screen reader. The record holds text of other people and programs: a character that
// is not seen stands as its code (PlainText), and a key or a value in a script written from right to left is isolated, so it
// cannot change places with what stands beside it.
const props = defineProps<{ value: unknown; label: string }>()
// `JSON.stringify` escapes a line end inside a string, so each line end of the text is one of the layout. A line of plain
// characters is one part: a record can have thousands of lines.
const lines = computed(() =>
  (JSON.stringify(props.value, null, 2) ?? 'null').split('\n').map((line) => (/[^ -~]/.test(line) ? line.split(/("(?:[^"\\]|\\.)*")/).filter(Boolean) : [line])),
)
</script>

<template>
  <pre class="code-block" dir="ltr" tabindex="0" role="region" :aria-label="label"><code><template v-for="(line, i) in lines" :key="i">{{ i ? '\n' : '' }}<template v-for="(part, k) in line" :key="k"><bdi v-if="line.length > 1 && part.startsWith('&quot;')" dir="ltr"><PlainText :text="part" /></bdi><PlainText v-else :text="part" /></template></template></code></pre>
</template>
