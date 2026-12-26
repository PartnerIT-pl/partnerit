<script setup lang="ts">
// How long something has been waited for, beside the words that say what: from the third second on, when the wait is
// noticeable. Not announced: a screen reader would count along. Its room is kept from the start (`.wait-time`), so the
// words beside it do not wrap anew when it appears or gets another digit.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

defineOptions({ inheritAttrs: false })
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
  <span class="muted wait-time"><span v-if="seconds >= 3" aria-hidden="true" v-bind="$attrs">{{ t('connect.run.seconds', { n: seconds }) }}</span></span>
</template>
