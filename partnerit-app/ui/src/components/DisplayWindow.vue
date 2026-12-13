<script setup lang="ts">
// The page of a separate window of a display session (src-tauri/src/display_windows.rs): it asks Rust which session
// its window shows, opens its own view of it (the same frame stream as a tab's view, desktop-session.ts) and keeps the
// window the size of the program's desktop. Only the mounting is here; the look of the window belongs to the interface
// package of display sessions.
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApiError, type DisplayShown } from '../api'
import { DesktopSession } from '../desktop-session'
import { errorText } from '../text'

const { t, te } = useI18n()
const canvas = ref<HTMLCanvasElement | null>(null)
const shown = ref<DisplayShown | null>(null)
const desktop = ref<DesktopSession | null>(null)
const failure = ref<ApiError | null>(null)

onMounted(async () => {
  try {
    const info = await api.displayWindowInfo()
    shown.value = info
    // The person may always type into a display session: the core takes the input of its own view.
    const session = new DesktopSession(info.name, 'display', info.core)
    session.inputAllowed = () => true
    desktop.value = session
    document.title = `${info.program} - PartnerIT`
    if (canvas.value) await session.start(canvas.value)
    session.setVisible(true)
    session.focus()
    // The window follows the desktop's size (the core sizes the display to its program).
    watch(
      () => [session.state.width, session.state.height] as const,
      ([width, height]) => {
        if (width && height) void api.displayWindowFit(info.name, width, height, info.core).catch(() => {})
      },
      { immediate: true },
    )
  } catch (e) {
    failure.value = asApiError(e)
  }
})

onBeforeUnmount(() => void desktop.value?.dispose())
</script>

<template>
  <main class="display-window" data-testid="display-window">
    <p v-if="failure" role="alert" data-testid="display-window-error">{{ errorText(t, te, failure) }}</p>
    <p v-else-if="desktop?.state.error" role="alert" data-testid="display-window-error">{{ errorText(t, te, desktop.state.error) }}</p>
    <p v-else-if="desktop?.state.status === 'ended' && shown" data-testid="display-window-ended">{{ t('rdp.view.ended', { name: shown.program }) }}</p>
    <canvas ref="canvas" tabindex="0" data-testid="display-window-canvas" :aria-label="shown?.program ?? ''"></canvas>
  </main>
</template>

<style scoped>
.display-window {
  margin: 0;
  width: 100vw;
  height: 100vh;
  overflow: hidden;
}
.display-window canvas {
  display: block;
  max-width: 100%;
  max-height: 100%;
  object-fit: contain;
}
</style>
