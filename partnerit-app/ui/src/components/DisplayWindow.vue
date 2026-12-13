<script setup lang="ts">
// The page of a separate window of a display session (src-tauri/src/display_windows.rs). It asks which session its
// window shows (`display_window_info`), opens its own view of it and draws it with DisplayStage.vue: the programs
// without a desktop around them, one bar above them with whose programs they are, the core, and "Move to a tab". The
// window keeps the size of the desktop plus that bar (`display_window_fit`), so it looks like the program's own window.
//
// This page has no workspace and no services: it reads the core's list of display sessions itself (the command and
// the event `display_sessions`) for the session's state, and the list of cores for the core's name. The window's
// title says the programs and the core as well (`document.title`).
//
// The keyboard: the canvas has it from the start and every key goes to the programs, except Ctrl+F6, which moves
// between the canvas and the bar's button (the one way out of an application region in a window that has no other
// regions); Escape on the bar goes back to the canvas.
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch, watchEffect } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, coresApi, listenCore, type ApiError, type DisplayShown, type DisplayView } from '../api'
import { coreRow, coreShortName, cores } from '../cores'
import { DesktopSession } from '../desktop-session'
import { errorText } from '../text'
import DisplayStage from './DisplayStage.vue'
import Icon from './ui/Icon.vue'

const { t, te } = useI18n()
const shown = ref<DisplayShown | null>(null)
const desktop = shallowRef<DesktopSession | null>(null)
const view = ref<DisplayView | undefined>(undefined)
const known = ref(false)
const failure = ref<ApiError | null>(null)
const problem = ref<ApiError | null>(null)
const stage = ref<InstanceType<typeof DisplayStage> | null>(null)
const coreName = ref<string | null>(null)
/** A new view mounts the stage again. */
const generation = ref(0)
const offs: (() => void)[] = []
/** The programs' name, as the main window named them when it opened this window (this page has no list of agents to
 * name them itself). */
const label = computed(() => shown.value?.program ?? '')

function newView(info: DisplayShown): DesktopSession {
  // The person's input always reaches a display session: the core applies the input of its own view.
  const session = new DesktopSession(info.name, 'display', info.core)
  session.inputAllowed = () => true
  return session
}

function setList(list: DisplayView[]): void {
  const info = shown.value
  if (!info) return
  view.value = list.find((d) => d.name === info.name)
  known.value = true
}

onMounted(async () => {
  try {
    const info = await api.displayWindowInfo()
    shown.value = info
    desktop.value = newView(info)
    offs.push(await listenCore<DisplayView[]>('display_sessions', (list, core) => core === info.core && setList(list)))
    void api.displaySessions(info.core).then(setList, () => {})
    try {
      cores.view = await coresApi.list()
      coreName.value = coreShortName(t, coreRow(info.core))
    } catch {
      coreName.value = info.core
    }
  } catch (e) {
    failure.value = asApiError(e)
  }
  document.addEventListener('keydown', onKey, true)
})

// The window's title says the programs and the core, as the bar does.
watchEffect(() => {
  if (shown.value) document.title = t('display.windowTitle', { label: label.value, core: coreName.value ?? shown.value.core })
})

// The window follows the desktop's size, with the bar above it.
watch(
  () => [desktop.value?.state.width, desktop.value?.state.height] as const,
  ([width, height]) => {
    const info = shown.value
    if (!info || !width || !height) return
    requestAnimationFrame(() => void api.displayWindowFit(info.name, width, height + (stage.value?.chrome() ?? 0), info.core).catch(() => {}))
  },
)

onBeforeUnmount(() => {
  document.removeEventListener('keydown', onKey, true)
  for (const off of offs.splice(0)) off()
  void desktop.value?.dispose()
})

function onKey(e: KeyboardEvent): void {
  if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key === 'F6') {
    e.preventDefault()
    e.stopPropagation()
    if (document.activeElement?.closest('[data-testid=display-bar]')) desktop.value?.focus()
    else stage.value?.focusBar()
  } else if (e.key === 'Escape' && document.activeElement?.closest('[data-testid=display-bar]')) {
    e.preventDefault()
    desktop.value?.focus()
  }
}

async function move(): Promise<void> {
  const info = shown.value
  if (!info) return
  problem.value = null
  try {
    // The window closes when the session's tab opens in the main window.
    await api.displayMove(info.name, 'tab', undefined, info.core)
  } catch (e) {
    problem.value = asApiError(e)
  }
}

function reopen(): void {
  const info = shown.value
  if (!info) return
  void desktop.value?.dispose()
  desktop.value = newView(info)
  generation.value++
}
</script>

<template>
  <main class="display-window" data-testid="display-window">
    <p v-if="failure" class="term-status" data-tone="danger" role="alert" data-testid="display-window-error">
      <Icon name="alert" /><span>{{ errorText(t, te, failure) }}</span>
    </p>
    <DisplayStage
      v-else-if="desktop && shown"
      :key="generation"
      ref="stage"
      :desktop="desktop"
      place="window"
      :active="true"
      :label="label"
      :core-name="coreName"
      :view="view"
      :known="known"
      id-base="display-window"
      :problem="problem"
      @move="move()"
      @reopen="reopen()"
    />
  </main>
</template>
