<script setup lang="ts">
// The two drawings of the first-start choice (ui-atoms/icons: inline SVG, decorative, hidden from assistive technology;
// the tile's title and facts say what the mode is). Every fill and stroke is a colour role of tokens.css, set by the
// classes in views.css, so the drawings follow the light and the dark scheme and take the system's colours when
// colours are forced. No gradient, no shadow, no external file.
//   standalone: one computer with a terminal and its own store of data next to it;
//   server:     three workstations joined to one server.
import type { WorkMode } from '../api'

defineProps<{ mode: WorkMode }>()

/** The three workstations of the server drawing, by the x of their left edge. */
const STATIONS = [22, 98, 174]
</script>

<template>
  <svg class="mode-art" viewBox="0 0 240 120" aria-hidden="true" focusable="false">
    <template v-if="mode === 'standalone'">
      <path class="art-ground" d="M30 98H210" />
      <rect class="art-frame" x="52" y="22" width="100" height="64" rx="5" />
      <path class="art-line" d="M53 35H151" />
      <circle class="art-mark" cx="61" cy="28.5" r="2" />
      <circle class="art-mark" cx="68" cy="28.5" r="2" />
      <circle class="art-mark" cx="75" cy="28.5" r="2" />
      <path class="art-accent" d="M63 46l6 5-6 5" />
      <path class="art-accent" d="M75 56h12" />
      <path class="art-line" d="M63 67h46" />
      <path class="art-line" d="M63 76h30" />
      <path class="art-base" d="M40 90H164L158 98H46Z" />
      <path class="art-store" d="M176 68v24c0 3.3 6.3 6 14 6s14-2.7 14-6V68" />
      <ellipse class="art-store" cx="190" cy="68" rx="14" ry="6" />
      <path class="art-accent-thin" d="M176 80c0 3.3 6.3 6 14 6s14-2.7 14-6" />
    </template>
    <template v-else>
      <path class="art-accent" d="M120 46v12M44 70V58h152v12M120 58v12" />
      <rect class="art-frame" x="92" y="16" width="56" height="30" rx="4" />
      <path class="art-line" d="M93 31H147" />
      <circle class="art-dot" cx="102" cy="23.5" r="2.5" />
      <circle class="art-dot" cx="102" cy="38.5" r="2.5" />
      <path class="art-line" d="M112 23.5h26M112 38.5h26" />
      <g v-for="x in STATIONS" :key="x">
        <rect class="art-frame" :x="x" y="70" width="44" height="28" rx="4" />
        <path class="art-accent-thin" :d="`M${x + 9} 79l4 4-4 4`" />
        <path class="art-line" :d="`M${x + 19} 87h10`" />
        <path class="art-line" :d="`M${x + 22} 98v5M${x + 12} 103h20`" />
      </g>
    </template>
  </svg>
</template>
