<script setup lang="ts">
// The time left to answer a question that waits for the person, the same quiet line everywhere (job-7sat; owner,
// 2026-12-22: secondary information, never the centre of the question): a password or a host key, an RDP, VNC or web
// question, a held command, an agent's question about the person's session, a pairing, the link's and the installer's
// questions. Small muted text with a clock, at the start of the question's row of buttons; numbers of equal width, so
// the line does not move as they change; no red, no blinking, no bar. In the last 10 seconds the text takes the normal
// text colour, a small step and nothing more.
//
// `until` is a moment of this page's own clock (performance.now(), answer-deadline.ts), set when the question arrived;
// null (no limit) shows nothing. At zero the line stays at 0:00: the core ends the question itself, and the question
// goes when the core says so, never before.
//
// Assistive technology reads the line where it stands, but the ticking is not announced. One polite note, once, when
// 10 seconds are left: its own live region, inside the question, because a modal dialog makes the page's regions inert
// (notify.ts keeps their text until the dialog closes, when the note would be too late).
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { formatTime } from '../../text'
import Icon from './Icon.vue'

const props = withDefaults(
  defineProps<{
    until: number | null | undefined
    /** The catalogue key of the line, with `{time}`: what happens at zero, when that is more than "answer". */
    label?: string
    testid?: string
    /** Whether the note at 10 seconds is said (off where several timers stand together, as in the approvals). */
    note?: boolean
  }>(),
  { label: 'timeLeft.answerWithin', testid: undefined, note: true },
)
const { t } = useI18n()
const SOON_MS = 10_000

const now = ref(performance.now())
let timer: number | undefined
watch(
  () => props.until,
  (until) => {
    window.clearInterval(timer)
    timer = undefined
    now.value = performance.now()
    if (typeof until === 'number') timer = window.setInterval(() => (now.value = performance.now()), 1000)
  },
  { immediate: true },
)
onBeforeUnmount(() => window.clearInterval(timer))

const left = computed(() => (typeof props.until === 'number' ? Math.max(0, props.until - now.value) : null))
const soon = computed(() => left.value !== null && left.value <= SOON_MS)
/** The note, set once when the last 10 seconds begin (not for a question that arrived with less: it is read anyway). */
const said = ref('')
let started = false
watch(
  left,
  (ms) => {
    if (ms === null) return
    if (!started) {
      started = true
      if (ms <= SOON_MS) return
    }
    if (ms <= SOON_MS && !said.value && props.note) said.value = t('timeLeft.soon', { n: Math.max(1, Math.ceil(ms / 1000)) })
  },
  { immediate: true },
)
</script>

<template>
  <span v-if="left !== null" class="time-left" :data-soon="soon || undefined">
    <Icon name="clock" /><span :data-testid="testid">{{ t(label, { time: formatTime(left) }) }}</span>
    <span class="visually-hidden" aria-live="polite">{{ said }}</span>
  </span>
</template>
