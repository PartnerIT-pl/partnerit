<script setup lang="ts">
// The time left before a question is refused by itself: one badge with the same words for a held command, an agent's
// question about the person's session and a pairing. `until` is a moment of this page's own clock (performance.now()),
// set when the question arrived: the core's clock may differ from this computer's. Under a minute it is a warning, in
// its words and icon too, not by colour alone.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { formatTime } from '../../text'
import StatusBadge from './StatusBadge.vue'

const props = defineProps<{ until: number; testid?: string }>()
const { t } = useI18n()
const URGENT_MS = 60_000

const now = ref(performance.now())
let timer: number | undefined
onMounted(() => (timer = window.setInterval(() => (now.value = performance.now()), 1000)))
onBeforeUnmount(() => window.clearInterval(timer))
const left = computed(() => Math.max(0, props.until - now.value))
</script>

<template>
  <StatusBadge :tone="left < URGENT_MS ? 'danger' : 'neutral'" icon="clock" class="time-left"><span :data-testid="testid">{{ t('approvals.timeLeft', { time: formatTime(left) }) }}</span></StatusBadge>
</template>
