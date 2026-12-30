<script setup lang="ts">
// Inline SVG icons drawn for this application (24×24 strokes in `currentColor`). An icon is always decorative: the
// text next to it, or the accessible name of its button, says what it means. It has no <title>, so it adds nothing to
// the text content of the element it sits in (the window self-test compares texts exactly).
import { computed } from 'vue'

const PATHS = {
  menu: ['M4 7h16', 'M4 12h16', 'M4 17h16'],
  plus: ['M12 5v14', 'M5 12h14'],
  x: ['M6 6l12 12', 'M18 6L6 18'],
  // Two tabs together: side by side, one above the other, and changing places; one of them alone; a tab's name.
  columns: ['M3.5 5.5A1.5 1.5 0 0 1 5 4h14a1.5 1.5 0 0 1 1.5 1.5v13A1.5 1.5 0 0 1 19 20H5a1.5 1.5 0 0 1-1.5-1.5z', 'M12 4v16'],
  rows: ['M3.5 5.5A1.5 1.5 0 0 1 5 4h14a1.5 1.5 0 0 1 1.5 1.5v13A1.5 1.5 0 0 1 19 20H5a1.5 1.5 0 0 1-1.5-1.5z', 'M3.5 12h17'],
  swap: ['M4 8.5h15', 'M15.5 5L19 8.5 15.5 12', 'M20 15.5H5', 'M8.5 12L5 15.5 8.5 19'],
  /** Two lines that become one. */
  merge: ['M4 5.5h2.5a5 5 0 0 1 4.3 2.4L13 12', 'M4 18.5h2.5a5 5 0 0 0 4.3-2.4L13 12h7', 'M16.5 8.5L20 12l-3.5 3.5'],
  single: ['M9 4H4v5', 'M15 4h5v5', 'M20 15v5h-5', 'M4 15v5h5'],
  pencil: ['M4.5 19.5l1-4L16 5a2.1 2.1 0 0 1 3 3L8.5 18.5z', 'M14 7l3 3'],
  resize: ['M12 4v16', 'M8.5 8.5L5 12l3.5 3.5', 'M15.5 8.5L19 12l-3.5 3.5'],
  terminal: ['M3 5.5A1.5 1.5 0 0 1 4.5 4h15A1.5 1.5 0 0 1 21 5.5v13a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5z', 'M7 9.5l3 2.5-3 2.5', 'M12.5 15h4.5'],
  agent: ['M5 9.5A1.5 1.5 0 0 1 6.5 8h11A1.5 1.5 0 0 1 19 9.5v8a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 17.5z', 'M12 4.5V8', 'M9.5 13h.01', 'M14.5 13h.01', 'M2.5 12.5v2', 'M21.5 12.5v2'],
  sessions: ['M4 4.5h16v6H4z', 'M4 13.5h16v6H4z', 'M8 7.5h.01', 'M8 16.5h.01', 'M12 7.5h4', 'M12 16.5h4'],
  shield: ['M12 3l7 3v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6z'],
  shieldCheck: ['M12 3l7 3v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6z', 'M9 12l2 2 4-4'],
  shieldOff: ['M12 3l7 3v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6z', 'M4 4l16 16'],
  list: ['M9 6h11', 'M9 12h11', 'M9 18h11', 'M4.5 6h.01', 'M4.5 12h.01', 'M4.5 18h.01'],
  alertOctagon: ['M8.3 3.5h7.4l5.2 5.2v6.6l-5.2 5.2H8.3l-5.2-5.2V8.7z', 'M12 8v5', 'M12 16.2h.01'],
  alert: ['M12 4l9 16H3z', 'M12 10v4', 'M12 17h.01'],
  /** A Kubernetes cluster: a wheel with six spokes. */
  cluster: ['M12 3.5l7.4 4.25v8.5L12 20.5l-7.4-4.25v-8.5z', 'M12 9.2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6z', 'M12 3.5v5.7', 'M12 14.8v5.7', 'M19.4 7.75l-5 2.85', 'M9.6 13.4l-5 2.85', 'M4.6 7.75l5 2.85', 'M14.4 13.4l5 2.85'],
  cloud: ['M7 18.5a4 4 0 0 1-.6-7.95A6 6 0 0 1 17.9 9.6 4.5 4.5 0 0 1 17.5 18.5z'],
  cloudCheck: ['M7 18.5a4 4 0 0 1-.6-7.95A6 6 0 0 1 17.9 9.6 4.5 4.5 0 0 1 17.5 18.5z', 'M9.5 14l2 2 3.5-3.5'],
  cloudOff: ['M7 18.5a4 4 0 0 1-.6-7.95A6 6 0 0 1 17.9 9.6 4.5 4.5 0 0 1 17.5 18.5z', 'M3 3l18 18'],
  cloudUp: ['M7 18.5a4 4 0 0 1-.6-7.95A6 6 0 0 1 17.9 9.6 4.5 4.5 0 0 1 17.5 18.5z', 'M12 16.5v-5', 'M9.5 14L12 11.5l2.5 2.5'],
  ban: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z', 'M5.6 5.6l12.8 12.8'],
  check: ['M5 12.5l4.5 4.5L19 7.5'],
  pause: ['M9 5v14', 'M15 5v14'],
  play: ['M7.5 5l11 7-11 7z'],
  eye: ['M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z', 'M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z'],
  lock: ['M6 11h12v9.5H6z', 'M8.5 11V8a3.5 3.5 0 0 1 7 0v3'],
  key: ['M15 4a5 5 0 1 0 0 10a5 5 0 1 0 0-10z', 'M11.5 12.5L4 20', 'M7 17l2 2', 'M5 19l1.5 1.5'],
  hash: ['M5 9h14', 'M5 15h14', 'M10 4L8 20', 'M16 4l-2 16'],
  fingerprint: ['M7.5 18.5c.8-1.8 1-3.6 1-5.5a3.5 3.5 0 0 1 7 0c0 2.2-.3 4.3-1 6', 'M12 13c0 2.5-.4 4.7-1.3 6.7', 'M5 14.5c.3-1 .5-2.2.5-3.5a6.5 6.5 0 0 1 11.3-4.4', 'M18.3 9.5c.1.5.2 1 .2 1.5 0 1.3-.1 2.5-.3 3.6'],
  question: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z', 'M9.6 9.4a2.5 2.5 0 1 1 3.4 2.4c-.6.3-1 .8-1 1.5v.4', 'M12 17h.01'],
  trash: ['M4 6.5h16', 'M9.5 6.5V4.5h5v2', 'M6.5 6.5l1 13h9l1-13', 'M10 10.5v5.5', 'M14 10.5v5.5'],
  power: ['M12 3.5v8', 'M6.6 6.6a7.5 7.5 0 1 0 10.8 0'],
  user: ['M12 12a4 4 0 1 0 0-8a4 4 0 1 0 0 8z', 'M4.5 20.5a7.5 7.5 0 0 1 15 0'],
  logOut: ['M14.5 4.5h4a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-4', 'M9.5 8l-4 4 4 4', 'M5.5 12h10'],
  chevronDown: ['M6 9l6 6 6-6'],
  chevronRight: ['M9 6l6 6-6 6'],
  keyboard: ['M3 6.5A1.5 1.5 0 0 1 4.5 5h15A1.5 1.5 0 0 1 21 6.5v11a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z', 'M7 9.5h.01', 'M11 9.5h.01', 'M15 9.5h.01', 'M7 13h.01', 'M17 9.5h.01', 'M8 15.5h8'],
  clock: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z', 'M12 7.5V12l3 2'],
  paste: ['M8.5 5h-3v15h13V5h-3', 'M8.5 3.5h7v3h-7z', 'M9 11h6', 'M9 14.5h6'],
  selectAll: ['M4.5 7.5v-3h3', 'M16.5 4.5h3v3', 'M19.5 16.5v3h-3', 'M7.5 19.5h-3v-3', 'M8.5 9.5h7', 'M8.5 14.5h7'],
  copy: ['M8.5 8.5h11v11h-11z', 'M15.5 8.5v-4h-11v11h4'],
  info: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z', 'M12 11v6', 'M12 7.5h.01'],
  refresh: ['M19.5 9A8 8 0 0 0 5 7.5', 'M19.5 4v5h-5', 'M4.5 15a8 8 0 0 0 14.5 1.5', 'M4.5 20v-5h5'],
  folder: ['M3 7a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z'],
  filter: ['M4 5h16l-6 7.5V18l-4 2v-7.5z'],
  arrowUp: ['M12 19V5', 'M6 11l6-6 6 6'],
  arrowDown: ['M12 5v14', 'M6 13l6 6 6-6'],
  circle: ['M12 5a7 7 0 1 0 0 14a7 7 0 1 0 0-14z'],
  issues: ['M4.5 5.5h3v3h-3z', 'M4.5 15.5h3v3h-3z', 'M11 7h8.5', 'M11 17h8.5', 'M6 8.5v7'],
  workspace: ['M4 9V5.5A1.5 1.5 0 0 1 5.5 4H9', 'M15 4h3.5A1.5 1.5 0 0 1 20 5.5V9', 'M20 15v3.5a1.5 1.5 0 0 1-1.5 1.5H15', 'M9 20H5.5A1.5 1.5 0 0 1 4 18.5V15', 'M9 9h6v6H9z'],
  news: ['M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8z'],
  dot: ['M12 10a2 2 0 1 0 0 4a2 2 0 1 0 0-4z'],
  sliders: ['M4 7.5h8.5', 'M17.5 7.5H20', 'M15 5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5z', 'M4 16.5h2.5', 'M11.5 16.5H20', 'M9 14a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5z'],
  // A tunnel: an arch over a road; the SSH tunnel of a VNC session.
  tunnel: ['M3 20h18', 'M5 20v-7a7 7 0 0 1 14 0v7', 'M9 20v-6a3 3 0 0 1 6 0v6'],
  download: ['M12 4v11', 'M7.5 10.5L12 15l4.5-4.5', 'M5 19.5h14'],
  upload: ['M12 15V4', 'M7.5 8.5L12 4l4.5 4.5', 'M5 19.5h14'],
  file: ['M6.5 3.5h7l4 4v13h-11z', 'M13.5 3.5v4h4'],
  appWindow: ['M3.5 5.5A1.5 1.5 0 0 1 5 4h14a1.5 1.5 0 0 1 1.5 1.5v13A1.5 1.5 0 0 1 19 20H5a1.5 1.5 0 0 1-1.5-1.5z', 'M3.5 8.5h17', 'M6.5 6.25h.01', 'M9 6.25h.01'],
  inTab: ['M3.5 9.5v9A1.5 1.5 0 0 0 5 20h14a1.5 1.5 0 0 0 1.5-1.5v-9', 'M3.5 9.5V5.5A1.5 1.5 0 0 1 5 4h5l1.5 2.5V9.5', 'M3.5 9.5h17'],
  monitor: ['M3 5.5A1.5 1.5 0 0 1 4.5 4h15A1.5 1.5 0 0 1 21 5.5v10a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 15.5z', 'M12 17v3.5', 'M8 20.5h8'],
  book: ['M5 5.5A1.5 1.5 0 0 1 6.5 4H19v13H6.5A1.5 1.5 0 0 0 5 18.5z', 'M5 18.5A1.5 1.5 0 0 0 6.5 20H19v-3', 'M9 8.5h6', 'M9 12h4'],
  server: ['M4 6.5A1.5 1.5 0 0 1 5.5 5h13A1.5 1.5 0 0 1 20 6.5v11a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 17.5z', 'M4 12h16', 'M7.5 8.5h.01', 'M7.5 15.5h.01', 'M11 8.5h5.5', 'M11 15.5h5.5'],
  layers: ['M12 4l8.5 4.25L12 12.5 3.5 8.25z', 'M3.5 12.25L12 16.5l8.5-4.25', 'M3.5 16.25L12 20.5l8.5-4.25'],
  chevronLeft: ['M15 6l-6 6 6 6'],
  bulb: ['M9.5 18h5', 'M10.5 21h3', 'M12 3a6 6 0 0 0-3.6 10.8c.7.6 1.1 1.3 1.1 2.2h5c0-.9.4-1.6 1.1-2.2A6 6 0 0 0 12 3z'],
  // A web session: a globe; its page's Back and the address's Go; a script dialog or an agent's request: a speech box.
  globe: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z', 'M3.5 12h17', 'M12 3c2.4 2.5 3.6 5.5 3.6 9s-1.2 6.5-3.6 9', 'M12 3c-2.4 2.5-3.6 5.5-3.6 9s1.2 6.5 3.6 9'],
  arrowLeft: ['M19 12H5', 'M11 6l-6 6 6 6'],
  arrowRight: ['M5 12h14', 'M13 6l6 6-6 6'],
  // Connect: a plug, its two pins up and its cable down.
  plug: ['M9 3.5v4.5', 'M15 3.5v4.5', 'M6.5 8h11v3a5.5 5.5 0 0 1-11 0z', 'M12 16.5v4'],
  search: ['M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13z', 'M15.5 15.5L20 20'],
  more: ['M5 11.4a.6.6 0 1 0 0 1.2a.6.6 0 1 0 0-1.2', 'M12 11.4a.6.6 0 1 0 0 1.2a.6.6 0 1 0 0-1.2', 'M19 11.4a.6.6 0 1 0 0 1.2a.6.6 0 1 0 0-1.2'],
  message: ['M4 5h16v11H10l-4 3.5V16H4z'],
  // What's new: a present, its lid, its ribbon and its bow.
  gift: ['M4 9h16v4H4z', 'M5.5 13v7h13v-7', 'M12 9v11', 'M12 9c-1.4-3-5-3.6-5-1.4S10.2 9 12 9z', 'M12 9c1.4-3 5-3.6 5-1.4S13.8 9 12 9z'],
} as const

export type IconName = keyof typeof PATHS

const props = defineProps<{ name: IconName }>()
const paths = computed(() => PATHS[props.name])
</script>

<template>
  <svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
    <path v-for="(d, i) in paths" :key="i" :d="d" />
  </svg>
</template>
