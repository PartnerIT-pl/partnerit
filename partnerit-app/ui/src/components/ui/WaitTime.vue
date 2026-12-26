<script setup lang="ts">
// How long something has been waited for, beside the words that say what: from the third second on, when the wait is
// noticeable. Not announced: a screen reader would count along.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
const seconds = ref(0)
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  const since = performance.now()
  timer = setInterval(() => (seconds.value = Math.floor((performance.now() - since) / 1000)), 500)
})
onBeforeUnmount(() => clearInterval(timer))
</script>

<template>
  <span v-if="seconds >= 3" class="muted wait-time" aria-hidden="true">{{ t('connect.run.seconds', { n: seconds }) }}</span>
</template>
