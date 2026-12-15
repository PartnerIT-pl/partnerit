<script setup lang="ts">
// The mark of an agent CLI next to its name (cli-marks.ts). Decorative: hidden from assistive technology, and it adds
// no text to the element it sits in (the window self-test compares texts exactly). Nothing for an unknown CLI.
import { computed } from 'vue'
import { cliMark } from '../../cli-marks'

const props = defineProps<{ cli: string }>()
const svg = computed(() => cliMark(props.cli))
</script>

<template>
  <!-- Markup of the project's own files, held to shapes and fill colours by scripts/check-cli-marks.mjs. -->
  <span v-if="svg" class="cli-mark" aria-hidden="true" :data-cli="cli" v-html="svg"></span>
</template>
