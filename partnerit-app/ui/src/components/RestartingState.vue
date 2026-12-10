<script setup lang="ts">
// What is shown between the change of the work mode and the restart of the application: the window is about to close
// and open again, so there is nothing to press. The heading takes the keyboard when the state appears, so that a
// screen reader says it (the notifications' live regions wait while a dialog is open, and this state can be in one).
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WorkMode } from '../api'
import LoadingState from './ui/LoadingState.vue'

defineProps<{ mode: WorkMode; titleId: string; textId?: string }>()
const { t } = useI18n()
const title = ref<HTMLElement | null>(null)

onMounted(() => title.value?.focus())
</script>

<template>
  <div class="restarting" data-testid="restarting" :data-mode="mode">
    <LoadingState :label="t('mode.restarting.title')" />
    <div class="restarting-text">
      <h2 :id="titleId" ref="title" tabindex="-1">{{ t('mode.restarting.title') }}</h2>
      <p :id="textId" class="muted">{{ t('mode.restarting.mode', { mode: t(`mode.name.${mode}`) }) }}</p>
    </div>
  </div>
</template>
