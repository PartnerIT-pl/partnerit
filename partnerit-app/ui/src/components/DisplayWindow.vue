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
import { api, asApiError, coresApi, type ApiError, type DisplayShown, type DisplayView, type RdpPromptsView, type RdpQuestion } from '../api'
import { coreRow, coreShortName, cores } from '../cores'
import { DesktopSession } from '../desktop-session'
import { heldShortcut } from '../held-shortcut'
import { errorText } from '../text'
import { listenList, readList, services } from '../services'
import { windowsSession, windowsSessionOffered } from '../windows-session'
import ContentMenu from './ContentMenu.vue'
import DisplayStage from './DisplayStage.vue'
import RdpPromptDialog from './RdpPromptDialog.vue'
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

/** The window's own RDP questions for the core (their session is the core's id): the questions of opening its Windows
 *  session over Remote Desktop. A question of an agent's RDP session stays with the main window. */
function setRdp(core: string, questions: RdpQuestion[]): void {
  services.rdpPrompts = questions.filter((q) => q.session === core).map((q) => ({ ...q, core }))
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
    offs.push(await listenList<DisplayView[]>('display_sessions', (list, core) => core === info.core && setList(list)))
    // The window's own RDP questions for this core (opening its Windows session over Remote Desktop) are asked here
    // too, where the person pressed the button, not only in the main window.
    offs.push(await listenList<RdpPromptsView>('rdp-prompts', (v, core) => core === info.core && setRdp(info.core, v.questions)))
    void readList('rdp-prompts', info.core, () => api.rdpPromptsPending(info.core), (v) => setRdp(info.core, v.questions)).catch(() => {})
    void readList('display_sessions', info.core, () => api.displaySessions(info.core), setList).catch(() => {})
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

// The window follows the desktop's size, with the bar above it and the lines under the bar (a line about the Windows
// session comes and goes).
const windows = computed(() => (shown.value && windowsSessionOffered(shown.value.core) ? windowsSession(shown.value.core) : null))
watch(
  () => [desktop.value?.state.width, desktop.value?.state.height, windows.value?.state, Boolean(windows.value?.outcome)] as const,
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

// Held, a key runs once: its repeats move nothing and do not reach the programs (job-2d9w).
const shortcut = heldShortcut()
function onKey(e: KeyboardEvent): void {
  if (shortcut.repeated(e)) return
  if (e.ctrlKey && !e.shiftKey && !e.altKey && e.key === 'F6') {
    shortcut.ran(e)
    if (document.activeElement?.closest('[data-testid=display-bar]')) desktop.value?.focus()
    else stage.value?.focusBar()
  } else if (e.key === 'Escape' && document.activeElement?.closest('[data-testid=display-bar]')) {
    shortcut.ran(e)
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
      :shown="true"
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
    <RdpPromptDialog v-if="shown" />
    <ContentMenu />
  </main>
</template>
