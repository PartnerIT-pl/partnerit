<script setup lang="ts">
// The Windows session of a core's installation while its UAC prompt waits (`elevated_uac`, job-1q6w), inside the run's
// view of CoreInstall.vue. Windows shows the prompt in the run's own RDP session; this view shows that session and the
// person answers the prompt in it with their own mouse and keyboard: Yes or No for an administrator, an administrator's
// name and password for a standard account. PartnerIT never presses a key in the prompt, and nothing typed here is kept.
//
// The session is drawn by the window's RDP view code (desktop-session.ts, protocol `install`, core_install/view.rs) at
// its own size, never scaled: the prompt's text stays sharp. The stage shows the middle of the desktop, where Windows
// puts the prompt (about 456 by 565 pixels of a 1280 by 800 desktop), and scrolls to the rest.
//
// Above it, in words: what Windows asks and how to answer, and the time left. Windows' own deadline is shorter than the
// window's wait: a Yes after it installs nothing, so the countdown runs to that deadline (core_install/plan.rs
// `UAC_DEADLINE_SECS`, 30 s less than `windows.rs` `UAC_WAIT`, which the event's `limit_s` carries). The time left is
// not a live region (it changes every second); the last minute is said once, through the run's polite region (`say`).
//
// `silent` (Windows' policy elevates without asking): CoreInstall.vue shows this view only when the installation has not
// started after a while. Its words then say that no prompt was expected, and the session does not take the keyboard: it
// appears unasked, and a key meant for the window could answer a prompt.
//
// Keyboard (accessibility/accessibility: focus never gets stuck): when the view appears the session has the keyboard,
// and every key goes to Windows, Tab and Escape included: Tab moves between the prompt's fields, Escape and Enter answer
// No there. That is what a Remote Desktop session does, and the hint under the session says it. Ctrl+F6 (or
// Ctrl+Shift+F6) leaves the session (`leave`): the run's own shortcut for leaving a desktop, caught before the session
// sees it. Escape never cancels the installation from the window: the dialog around a run stays open (CoreAddDialog.vue
// ignores Escape while the run is busy), and only "Cancel the installation" stops it.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { InstallUacEvent } from '../api'
import { DesktopSession } from '../desktop-session'
import { errorText } from '../text'
import { uacPromptKind, uacText, uacWords } from '../uac-prompt'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'

/** How much earlier than the window's wait (`limit_s`) a Yes stops installing (windows.rs `UAC_WAIT` minus plan.rs
 *  `UAC_DEADLINE_SECS`); an event with `deadline_s` says it itself. */
const DEADLINE_MARGIN_S = 30
/** The height of Windows' UAC prompt in pixels (about 456 by 565, centred on the desktop), and the room kept around it. */
const PROMPT_HEIGHT = 565
const PROMPT_MARGIN = 16
/** The time left that is said once. */
const LAST_MINUTE_S = 60

const props = defineProps<{
  plan: string
  uac: InstallUacEvent & { since: number }
  /** The session's desktop while its connection is open. */
  session: { width: number; height: number } | null
  headingTag: 'h2' | 'h3'
}>()
const emit = defineEmits<{ leave: []; say: [text: string] }>()
const { t, te } = useI18n()

const canvas = ref<HTMLCanvasElement | null>(null)
const stage = ref<HTMLElement | null>(null)
const section = ref<HTMLElement | null>(null)
const desktop = ref<DesktopSession | null>(null)
const state = computed(() => desktop.value?.state ?? null)

// ---- the time left

const now = ref(Date.now())
let ticker = 0
const deadline = computed(() => props.uac.since + 1000 * (props.uac.deadline_s ?? Math.max(0, props.uac.limit_s - DEADLINE_MARGIN_S)))
const left = computed(() => Math.max(0, Math.ceil((deadline.value - now.value) / 1000)))
const clock = computed(() => `${Math.floor(left.value / 60)}:${String(left.value % 60).padStart(2, '0')}`)
const minutes = computed(() => Math.round((props.uac.deadline_s ?? Math.max(0, props.uac.limit_s - DEADLINE_MARGIN_S)) / 60))
const timeTone = computed(() => (left.value <= LAST_MINUTE_S ? 'warning' : 'neutral'))
let toldLastMinute = false
watch(left, (s) => {
  if (s <= LAST_MINUTE_S && s > 0 && !toldLastMinute) {
    toldLastMinute = true
    emit('say', t(uacWords('uac.lastMinute', prompt.value)))
  }
})

// ---- words

const prompt = computed(() => uacPromptKind(props.uac.prompt))
const where = computed(() => ({ host: props.uac.host, account: props.uac.account ?? '', minutes: minutes.value }))
const canvasLabel = computed(() => t('cores.install.uac.canvas', where.value))
const problem = computed(() => {
  const s = state.value
  if (!props.session) return t('cores.install.uac.notOpen')
  if (s?.status === 'error' && s.error) return errorText(t, te, s.error)
  if (s?.status === 'ended') return t('cores.install.uac.ended')
  if (s?.problem) return errorText(t, te, s.problem)
  return null
})

// ---- the view

const frameSize = computed(() => {
  const w = state.value?.width || props.session?.width || 0
  const h = state.value?.height || props.session?.height || 0
  return w && h ? { inlineSize: `${w}px`, blockSize: `${h}px` } : undefined
})

/** The prompt's place: the middle of the desktop in the middle of the stage. When the stage is lower than the prompt,
 *  the prompt's lower part is shown, where its fields and its Yes and No are. */
function centre(): void {
  const s = stage.value
  const frame = s?.querySelector<HTMLElement>('.desktop-frame')
  if (!s || !frame) return
  s.scrollLeft = Math.max(0, (s.scrollWidth - s.clientWidth) / 2)
  const h = frame.offsetHeight
  const top = frame.offsetTop + (h - Math.min(PROMPT_HEIGHT, h)) / 2
  const bottom = top + Math.min(PROMPT_HEIGHT, h)
  s.scrollTop = s.clientHeight >= bottom - top + 2 * PROMPT_MARGIN ? top - (s.clientHeight - (bottom - top)) / 2 : bottom + PROMPT_MARGIN - s.clientHeight
}

async function show(asked = false): Promise<void> {
  await desktop.value?.dispose()
  desktop.value = null
  if (!props.session || !canvas.value) return
  const d = new DesktopSession(props.plan, 'install', null)
  d.inputAllowed = () => true
  desktop.value = d
  d.setVisible(true)
  await d.start(canvas.value)
  if (desktop.value !== d || d.state.status !== 'running') return
  await nextTick()
  centre()
  // The section comes into view with the prompt in it, under the line with the progress and Cancel (it stays at the top, views.css), then
  // the session takes the keyboard.
  const s = section.value
  const docked = s?.parentElement?.querySelector<HTMLElement>('.install-progress[data-docked=true]')
  if (s) {
    s.style.scrollMarginBlockStart = docked && getComputedStyle(docked).position === 'sticky' ? `${docked.offsetHeight + 4}px` : ''
    s.scrollIntoView({ block: 'start' })
  }
  // The session takes the keyboard when it appears, so the answer can start at once.
  if (asked || prompt.value !== 'silent') d.focus()
}

/** Ctrl+F6 and Ctrl+Shift+F6 leave the session; caught before the session's own keys. */
function onKey(e: KeyboardEvent): void {
  if (e.key === 'F6' && e.ctrlKey && !e.altKey && !e.metaKey) {
    e.preventDefault()
    e.stopPropagation()
    desktop.value?.releaseAll()
    emit('leave')
  }
}

onMounted(() => {
  ticker = window.setInterval(() => (now.value = Date.now()), 1000)
  void show()
})
onBeforeUnmount(() => {
  clearInterval(ticker)
  void desktop.value?.dispose()
})
// The connection came (or came back) after the view: open it then.
watch(
  () => props.session !== null,
  (open, was) => {
    if (open && !was) void show()
  },
)

defineExpose({ focus: () => desktop.value?.focus() })
</script>

<template>
  <section
    ref="section"
    class="install-uac"
    :data-state="uac.state"
    :data-prompt="prompt"
    :data-view="state?.status ?? 'none'"
    aria-labelledby="core-install-uac-title"
    data-testid="core-install-uac"
    @keydown.capture="onKey"
  >
    <div class="install-uac-head">
      <component :is="headingTag" id="core-install-uac-title" class="install-uac-title">{{ t(uacWords('uac.title', prompt), where) }}</component>
      <p class="install-uac-time" :data-tone="timeTone" data-testid="core-install-uac-time" :data-left="left">
        <Icon name="clock" /><span>{{ left > 0 ? t(uacWords('uac.left', prompt), { time: clock }) : t('cores.install.uac.timeUp') }}</span>
      </p>
    </div>
    <p id="core-install-uac-how" class="install-uac-how" data-testid="core-install-uac-how">{{ t(uacText('uac.how.', prompt), where) }}</p>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="core-install-uac-problem">
      <Icon name="alert" /><span>{{ problem }}</span>
      <button v-if="session" type="button" class="btn btn-sm" data-testid="core-install-uac-again" @click="show(true)">{{ t('cores.install.uac.showAgain') }}</button>
    </p>
    <div ref="stage" class="install-uac-stage" data-testid="core-install-uac-stage">
      <div class="desktop-frame" data-control="user" :style="frameSize">
        <canvas
          ref="canvas"
          class="desktop-canvas"
          tabindex="0"
          role="application"
          data-control="user"
          :aria-label="canvasLabel"
          :aria-describedby="prompt === 'silent' ? 'core-install-uac-how core-install-uac-keys' : 'core-install-uac-how core-install-uac-empty core-install-uac-keys'"
          aria-keyshortcuts="Control+F6"
          data-testid="core-install-uac-canvas"
        ></canvas>
      </div>
      <div v-if="session && (!state || state.status === 'starting')" class="desktop-overlay">
        <LoadingState :label="t('cores.install.uac.opening', where)" :text="t('cores.install.uac.opening', where)" />
      </div>
    </div>
    <p id="core-install-uac-keys" class="install-uac-keys" data-testid="core-install-uac-keys">{{ t(uacWords('uac.keys', prompt)) }}</p>
    <!-- After the keys: in a window of 800 pixels this is what may be below the fold, not the prompt's buttons or how to leave it. -->
    <p v-if="prompt !== 'silent'" id="core-install-uac-empty" class="install-uac-keys" data-testid="core-install-uac-empty">{{ t('cores.install.uac.empty') }}</p>
  </section>
</template>
