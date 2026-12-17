<script setup lang="ts">
// Text that nobody vouches for (a command, a path, a line of an output): text nodes only, and a character that is not seen
// (a control character, a direction mark) stands as its code, "U+202E".
import { pieces, type Piece } from '~/utils/excerpt-lines'

const props = defineProps<{ text?: string; pieces?: Piece[] }>()
const parts = computed(() => props.pieces ?? pieces(props.text ?? ''))
</script>

<template><template v-for="(x, k) in parts" :key="k"><span v-if="x.code" class="unseen">{{ x.text }}</span><template v-else>{{ x.text }}</template></template></template>
