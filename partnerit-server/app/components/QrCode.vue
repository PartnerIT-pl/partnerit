<script setup lang="ts">
// A QR code drawn in the page from a text (the otpauth address of the second factor). The code is computed in the
// browser by `uqr` (MIT, no dependencies, no network); nothing is sent anywhere and nothing is kept. Dark modules on a
// white field with the quiet zone of four modules the standard asks for, in both themes and in forced colours: a
// scanner needs that contrast, so the drawing does not follow the page's colours.
import { encode } from 'uqr'

const props = defineProps<{ value: string; label: string }>()
const QUIET = 4

const drawing = computed(() => {
  if (!props.value) return null
  const { data, size } = encode(props.value, { ecc: 'M', border: 0 })
  // One path of unit squares: a short shape that scales without gaps.
  let path = ''
  data.forEach((row, y) => row.forEach((dark, x) => {
    if (dark) path += `M${x + QUIET} ${y + QUIET}h1v1h-1z`
  }))
  return { path, box: size + QUIET * 2 }
})
</script>

<template>
  <svg v-if="drawing" class="qr-code" role="img" :aria-label="label" :viewBox="`0 0 ${drawing.box} ${drawing.box}`" shape-rendering="crispEdges" data-qr>
    <rect width="100%" height="100%" fill="#fff" />
    <path :d="drawing.path" fill="#000" />
  </svg>
</template>
