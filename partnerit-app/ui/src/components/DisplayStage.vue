<script setup lang="ts">
// The view of a display session (a desktop the core keeps for programs with a graphical interface), the same in a tab
// of the main window (DisplayPanel.vue) and in a separate window of its own (DisplayWindow.vue). The programs are the
// content; around them only one quiet bar: whose programs these are and on which core, the state when it is not the
// ordinary one, and the one action that moves the session to the other place ("Open in a window" in a tab, "Move to a
// tab" in a window).
//
// The states, each said in words and with an icon in the bar, never by colour alone:
//   - starting: the view is being opened;
//   - running: the programs are shown, and the person's input always reaches them (the core applies the input of its
//     own view; there is no taking of control as on an RDP or VNC session), so the canvas is an application region;
//   - disconnected: the Windows session of the display is disconnected or locked (the session's state, or the view
//     refused with `display_session_disconnected`); a line under the bar says when the picture comes back, and the
//     view opens again by itself once the session is active (`reopen`). For a core linked over WSS the line also
//     offers to open the session over Remote Desktop, and says while the window holds it (WindowsSessionLine.vue);
//   - window_here: the PartnerIT window runs on the desktop of an agent's display (the session's state, or the view refused
//     with `display_window_here`): as above, but unlocking helps nothing, so the line says what does;
//   - ended: the display session is gone (its conversation ended, "end all"); the picture greys out; a tab offers to
//     close, a separate window says it can be closed (its own close button does it).
//
// In a separate window there is no desktop around the programs: no padding and no footer, the desktop drawn at its own
// size, and the window follows the desktop's size (the parent fits it). A tiling compositor can give the window a size of
// its own instead (job-jtpn): the desktop is then scaled down as in a tab, never up, stands in the middle, and the bar says the scale. The keyboard: every key goes to the programs, except the window's own shortcuts; Ctrl+F6
// leaves the canvas for the bar (DisplayWindow.vue in a window, the workspace's regions in a tab).
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ApiError, DisplayView } from '../api'
import type { DesktopSession } from '../desktop-session'
import { emptyDisplayText, isEmptyDisplay } from '../display'
import { keysOf, withKeys } from '../keyboard'
import { mayTakeKeyboard } from '../pane-keyboard'
import { errorText } from '../text'
import DesktopEnd from './ui/DesktopEnd.vue'
import Icon from './ui/Icon.vue'
import LinkState from './LinkState.vue'
import LoadingState from './ui/LoadingState.vue'
import WindowsSessionLine from './WindowsSessionLine.vue'
import { windowsSessionOffered } from '../windows-session'

const props = defineProps<{
  desktop: DesktopSession
  place: 'tab' | 'window'
  /** On screen, alone or beside another tab; `active`: the tab that is worked in. */
  shown: boolean
  active: boolean
  /** Whose programs: "Your programs", "Programs of Claude Code, tab 3". */
  label: string
  /** The core's short name when it is to be named, else null. */
  coreName: string | null
  /** The session on the core's list; undefined when it is not on it (ended) or the list is not known. */
  view: DisplayView | undefined
  /** The list of display sessions is known: a session missing from it has ended. */
  known: boolean
  /** Unique within the page, for element ids. */
  idBase: string
  /** The tab of the agent whose programs these are is open: an empty display leads to it. */
  agentTab?: boolean
  /** Moving failed: shown under the bar. */
  problem: ApiError | null
}>()
const emit = defineEmits<{ move: []; close: []; reopen: []; agent: [] }>()
const { t, te } = useI18n()
const state = props.desktop.state
const canvas = ref<HTMLCanvasElement | null>(null)
const stage = ref<HTMLElement | null>(null)
const bar = ref<HTMLElement | null>(null)

/** Why there is no picture although the session goes on: the refusal of the view, by its code. */
const AWAY: Record<string, 'disconnected' | 'window_here'> = { display_session_disconnected: 'disconnected', display_window_here: 'window_here' }
const refusedAway = computed(() => (state.status === 'error' ? AWAY[state.error?.code ?? ''] : undefined))
const phase = computed<'starting' | 'running' | 'disconnected' | 'window_here' | 'ended' | 'error'>(() => {
  if (state.status === 'ended' || (state.status === 'running' && props.known && !props.view)) return 'ended'
  // The session's state is newer than the refusal of the view, which may have had the other reason.
  if (props.view && props.view.state !== 'active') return props.view.state
  if (refusedAway.value) return refusedAway.value
  if (state.status === 'error') return 'error'
  return state.status === 'starting' ? 'starting' : 'running'
})

// The desktop is back: a view that was refused while it was away is opened again.
watch(
  () => props.view?.state,
  (now) => {
    if (now === 'active' && refusedAway.value) emit('reopen')
  },
)

/** No program has a window: the picture is black, so words stand over it. */
const empty = computed(() => phase.value === 'running' && isEmptyDisplay(props.view))

/** The core is linked over WSS: the window can open its Windows session over Remote Desktop. */
const windowsOffered = computed(() => windowsSessionOffered(props.desktop.core))

/** The session goes on without a picture. */
const away = computed(() => phase.value === 'disconnected' || phase.value === 'window_here')

const STATE_ICON = { starting: 'monitor', running: 'appWindow', disconnected: 'alert', window_here: 'alert', ended: 'power', error: 'alert' } as const

// ---- scaled to fit, never up

const fit = ref({ width: 0, height: 0, scale: 1 })
let observer: ResizeObserver | null = null
function measure(): void {
  const s = stage.value
  if (!s || !state.width || !state.height) return
  const cs = getComputedStyle(s)
  const w = s.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
  const h = s.clientHeight - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom)
  if (w < 2 || h < 2) return
  const scale = Math.min(1, w / state.width, h / state.height)
  fit.value = { width: Math.floor(state.width * scale), height: Math.floor(state.height * scale), scale }
}
watch(() => [state.width, state.height], measure)
const percent = computed(() => Math.round(fit.value.scale * 100))

onMounted(() => {
  if (stage.value && typeof ResizeObserver === 'function') {
    observer = new ResizeObserver(measure)
    observer.observe(stage.value)
  }
  if (canvas.value) void props.desktop.start(canvas.value)
  props.desktop.setVisible(props.shown)
  if (props.active) takeKeyboard()
})
onBeforeUnmount(() => observer?.disconnect())

function takeKeyboard(): void {
  requestAnimationFrame(() => {
    measure()
    if (props.active && mayTakeKeyboard(stage.value?.closest<HTMLElement>('[role=tabpanel]'))) props.desktop.focus()
  })
}
watch(
  () => [props.shown, props.active] as const,
  ([shown]) => {
    props.desktop.setVisible(shown)
    if (shown) takeKeyboard()
  },
)

/** The height of what is drawn around the desktop (the bar and a state line): the separate window adds it. */
function chrome(): number {
  const s = stage.value
  return s ? Math.max(0, document.documentElement.clientHeight - s.clientHeight) : 0
}
/** The bar's action: the keyboard comes here with Ctrl+F6 in a separate window. */
function focusBar(): void {
  bar.value?.querySelector<HTMLButtonElement>('button')?.focus()
}
defineExpose({ chrome, focusBar })
</script>

<template>
  <div class="display-stage-wrap" :data-place="place" :data-state="phase" data-testid="display-view">
    <div ref="bar" class="term-bar display-bar" :data-tone="away ? 'warning' : 'neutral'" data-testid="display-bar" :data-state="phase">
      <Icon :name="STATE_ICON[phase]" />
      <span class="term-bar-text">
        <strong data-testid="display-label">{{ label }}</strong>
        <span v-if="coreName" class="muted" data-testid="display-core"> · {{ t('display.onCore', { core: coreName }) }}</span>
        <span v-if="phase !== 'running'" class="display-state" data-testid="display-state"> · {{ t(`display.state.${phase}`) }}</span>
        <span v-if="place === 'window' && phase === 'running' && percent < 100" class="muted" data-testid="display-scale"> · {{ t('display.scaled', { percent }) }}</span>
      </span>
      <span class="term-bar-end">
        <button
          v-if="phase === 'ended' && place === 'tab'"
          v-tip="withKeys(t('terminal.close'), 'closeTab')"
          type="button"
          class="btn btn-sm"
          data-testid="display-close"
          @click="emit('close')"
        ><Icon name="x" />{{ t('rdp.view.close') }}</button>
        <button
          v-else-if="phase !== 'ended'"
          type="button"
          class="btn btn-sm"
          :data-testid="place === 'tab' ? 'display-to-window' : 'display-to-tab'"
          @click="emit('move')"
        ><Icon :name="place === 'tab' ? 'appWindow' : 'inTab'" />{{ place === 'tab' ? t('display.toWindow') : t('display.toTab') }}</button>
      </span>
    </div>
    <!-- A core linked over WSS: the window can open its Windows session over Remote Desktop (WindowsSessionLine.vue). -->
    <WindowsSessionLine v-if="windowsOffered" :core="desktop.core ?? ''" :phase="phase" />
    <p v-else-if="phase === 'disconnected'" class="display-line" data-tone="warning" data-testid="display-disconnected">
      <Icon name="alert" /><span class="display-line-text" role="status">{{ t('display.disconnected') }}</span>
    </p>
    <p v-if="phase === 'window_here'" class="display-line" data-tone="warning" data-testid="display-window-here">
      <Icon name="alert" /><span class="display-line-text" role="status">{{ t('display.windowHere') }}</span>
    </p>
    <p v-if="problem" class="term-status" data-tone="danger" role="alert" data-testid="display-problem"><Icon name="alert" /><span>{{ errorText(t, te, problem) }}</span></p>
    <div ref="stage" class="desktop-stage display-stage" :data-place="place" data-testid="display-stage">
      <div v-show="!away && phase !== 'error'" class="desktop-frame" :data-ended="phase === 'ended'" :style="fit.width ? { inlineSize: `${fit.width}px`, blockSize: `${fit.height}px` } : undefined">
        <canvas
          ref="canvas"
          class="desktop-canvas"
          tabindex="0"
          :role="phase === 'running' ? 'application' : 'img'"
          :aria-label="t('display.canvas', { label })"
          :aria-describedby="place === 'tab' ? `${idBase}-foot` : undefined"
          aria-keyshortcuts="Control+F6"
          data-testid="display-canvas"
        ></canvas>
      </div>
      <LinkState v-if="phase !== 'ended'" variant="mark" :core="desktop.core" />
      <div v-if="empty" class="desktop-overlay display-empty" data-testid="display-empty">
        <div class="display-empty-text" role="status">
          <p class="display-empty-title">{{ t('display.empty.title') }}</p>
          <p>{{ emptyDisplayText(t, view) }}</p>
        </div>
        <button v-if="agentTab" type="button" class="btn btn-sm" data-testid="display-empty-agent" @click="emit('agent')"><Icon name="terminal" />{{ t('display.empty.toAgent') }}</button>
      </div>
      <div v-if="phase === 'starting'" class="desktop-overlay">
        <LoadingState :label="t('display.opening', { label })" :text="t('display.opening', { label })" />
      </div>
    </div>
    <p v-if="phase === 'error' && state.error" class="term-status" data-tone="danger" role="alert">
      <Icon name="alert" /><span data-testid="display-error">{{ errorText(t, te, state.error) }}</span>
    </p>
    <DesktopEnd v-else-if="phase === 'ended'" :code="state.code" :reason="state.reason" :said="state.code === 'view_message_invalid' ? undefined : place === 'tab' ? t('display.ended') : t('display.endedWindow')" />
    <p v-if="place === 'tab'" :id="`${idBase}-foot`" class="desktop-foot" data-testid="display-foot">
      <span v-if="state.width" data-testid="display-size">{{
        fit.scale < 1
          ? t('rdp.view.sizeScaled', { width: state.width, height: state.height, percent })
          : t('rdp.view.size', { width: state.width, height: state.height })
      }}</span>
      <span v-if="phase === 'running'">{{ t('display.hint', { leave: keysOf('nextRegion') }) }}</span>
      <LinkState v-if="phase !== 'ended'" variant="foot" :core="desktop.core" />
    </p>
  </div>
</template>
