<script setup lang="ts">
// The picture of the element a held web action is about (`approval_picture`): the application's own screenshot of the
// element, with password fields and fields the user edited covered. It is evidence for the decision, so it is shown at
// its own size (never scaled up, scaled down to the panel's width), with a frame that separates it from the panel, and
// with a text alternative that names the element. A hold without a picture says so in one quiet line.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'

const props = defineProps<{ id: string; core?: string; label: string }>()
const { t } = useI18n()
const url = ref<string | null>(null)
const missing = ref(false)

// The hold is announced before the application has taken the element's picture (the screenshot follows the hold), so a
// panel that opens at once can ask too early: it asks again for a few seconds before it says there is no picture.
const TRIES = 16
const PAUSE_MS = 250
let gone = false
onMounted(async () => {
  for (let i = 0; i < TRIES && !gone; i++) {
    try {
      const bytes = await api.approvalPicture(props.id, props.core)
      if (gone) return
      url.value = URL.createObjectURL(new Blob([bytes], { type: 'image/png' }))
      return
    } catch {
      await new Promise((r) => setTimeout(r, PAUSE_MS))
    }
  }
  if (!gone) missing.value = true
})
onBeforeUnmount(() => {
  gone = true
  if (url.value) URL.revokeObjectURL(url.value)
})
</script>

<template>
  <figure v-if="url" class="hold-picture" data-testid="hold-picture">
    <img :src="url" :alt="label ? t('approvals.picture.alt', { label }) : t('approvals.picture.altPlain')" />
    <figcaption class="muted">{{ t('approvals.picture.caption') }}</figcaption>
  </figure>
  <p v-else-if="missing" class="muted" data-testid="hold-picture-none">{{ t('approvals.picture.none') }}</p>
</template>
