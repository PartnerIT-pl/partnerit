<script setup lang="ts">
// The view of an RDP or VNC session's desktop in a tab (the sessions panel's "Show"). The desktop is the content; the
// panel around it stays quiet: one bar above it that says who has control and holds the actions, the desktop scaled
// down to fit (never up: text stays sharp), and one line below with its size and the keys that matter.
//
// Who has control is said three ways, never by colour alone: the bar's words and icon (an eye and "View only" while
// the agents have it; a keyboard and "You have control" while the user has it, with the warning mark on the bar's
// edge), a frame around the desktop while the user has it, and a mark on the tab (TerminalWorkspace.vue).
//
// The canvas is the keyboard's place in the tab: it is focusable and labelled. While the agents have control it is an
// image of the desktop and the keyboard moves on as anywhere else (Tab, F6). While the user has control it is an
// application region and every key goes to the session, except the window's own shortcuts (Ctrl+Shift with a letter,
// Ctrl+Page Up/Down, Ctrl+F6): Ctrl+Shift+D takes and gives back control from the keyboard, and Ctrl+F6 leaves the
// desktop. The session's pointer is drawn as a marker over the desktop while the agents have control; while the user
// has it, the user's own pointer is the session's.
//
// An RDP session has a second part, its PowerShell (PowerShellPanel.vue), shown in place of the desktop: the switch at the
// start of the bar changes between the two and is the way back. The bar keeps saying who has control, because it is one
// control for both. The desktop's canvas stays, unpainted, so its view goes on; its keys are not offered meanwhile, and
// every way that brings the keyboard to the tab leads to PowerShell (`desktop.instead`). In a short window at large text the
// tab scrolls as a whole; there the bar stays at the top of the PowerShell part, shortened to who has control, the switch and
// its button, because the command line would otherwise push it out of view (job-2g4o).
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { userHasControl } from '../services'
import { asApiError } from '../api'
import { errorText } from '../text'
import { keysBack, keysOf, withKeys } from '../keyboard'
import { mayTakeKeyboard } from '../pane-keyboard'
import { useRoving } from '../roving'
import { closeTab, elsewhere, giveBackControl, sessionOfTab, takeControl, type DesktopTab } from '../workspace'
import CoreElsewhere from './CoreElsewhere.vue'
import { vMore } from '../scroll-ends'
import HandoverQuestion from './HandoverQuestion.vue'
import { delegated, heldByPerson, personApi, questionFor } from '../person-sessions'
import { holderWords } from '../person-text'
import DesktopEnd from './ui/DesktopEnd.vue'
import Icon from './ui/Icon.vue'
import LinkState from './LinkState.vue'
import PowerShellPanel from './PowerShellPanel.vue'
import LoadingState from './ui/LoadingState.vue'

/** `shown`: on screen, alone or beside another tab; `active`: the tab that is worked in. */
const props = defineProps<{ tab: DesktopTab; shown: boolean; active: boolean }>()
const { t, te } = useI18n()
const desktop = props.tab.desktop
const state = desktop.state
const canvas = ref<HTMLCanvasElement | null>(null)
const panel = ref<HTMLElement | null>(null)
const stage = ref<HTMLElement | null>(null)
const keysBar = ref<HTMLElement | null>(null)

const row = computed(() => sessionOfTab(props.tab))
// A view of a core that is not the active one: the picture goes on, but its session's row (control, end) is that core's,
// so the bar says where the core is and nothing about control is offered (CoreElsewhere.vue).
const away = computed(() => elsewhere(desktop.core))
const ended = computed(() => state.status === 'ended' || (state.status === 'running' && !row.value && !away.value))
const control = computed<'user' | 'agent' | 'none'>(() => (ended.value || away.value || state.status !== 'running' ? 'none' : userHasControl(row.value) ? 'user' : 'agent'))
const byAgent = computed(() => row.value?.paused?.by === 'agent')
// The person's own desktop (design direct-connect.md 6.4): theirs from the start, with nobody to give control back to;
// once handed over, like an agent's, plus Take back. An agent's question for it waits under the bar.
const personHeld = computed(() => heldByPerson(row.value))
/** The keyboard is in the other of two tabs: the shortcut that brings it here. */
const back = computed(() => keysBack(props.tab.key))
const personDelegated = computed(() => delegated(row.value))
const personAgent = computed(() => holderWords(t, personDelegated.value ? row.value?.person?.delegate : row.value?.person?.request, desktop.core))
const personAsked = computed(() => (props.tab.kind === 'display' ? undefined : questionFor(props.tab.kind, props.tab.name, desktop.core)))
/** Amber only while agents wait for the person; the person's own session is an ordinary state (PersonBar.vue). */
const barTone = computed(() => (control.value !== 'user' ? 'neutral' : !personHeld.value ? 'warning' : row.value?.person?.request ? 'info' : 'neutral'))
async function takeBack(): Promise<void> {
  if (props.tab.kind === 'display') return
  state.problem = null
  try {
    await personApi.takeBack(props.tab.kind, props.tab.name, desktop.core)
    desktop.focus()
  } catch (e) {
    state.problem = asApiError(e)
  }
}

// ---- the desktop or the session's PowerShell

const powershell = props.tab.powershell
const powershellPart = ref<InstanceType<typeof PowerShellPanel> | null>(null)
const psShown = computed(() => Boolean(powershell?.state.shown))
const PARTS = [
  { shown: false, label: 'powershell.part.desktop', testid: 'desktop-part-desktop' },
  { shown: true, label: 'powershell.part.powershell', testid: 'desktop-part-powershell' },
] as const
function showPart(ps: boolean): void {
  if (powershell) powershell.state.shown = ps
  // Also when it is shown already: the button leads to it.
  takeKeyboard()
}
watch(
  psShown,
  (ps) => {
    desktop.instead = ps ? () => powershellPart.value?.focus() : null
    if (ps) desktop.releaseAll()
    desktop.setVisible(props.shown && !ps)
    if (props.active) takeKeyboard()
  },
)

/** The keys of the bar: what the local system would catch, sent as one combination (the names of `tmux_rdp_key` and
 * `tmux_vnc_key`, which are the same). */
const COMBOS = [
  { name: 'ctrl+alt+Delete', label: 'Ctrl+Alt+Del' },
  { name: 'super+r', label: 'Win+R' },
  { name: 'alt+Tab', label: 'Alt+Tab' },
  { name: 'ctrl+shift+Escape', label: 'Ctrl+Shift+Esc' },
]
useRoving(keysBar, { items: 'button', focusgroup: 'toolbar wrap' })

// ---- scaled to fit: the desktop's size times the largest scale up to 1 that fits the stage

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
const pointerStyle = computed(() => {
  const p = state.pointer
  if (!p || !state.width || !state.height) return null
  return { left: `${(p.x / state.width) * 100}%`, top: `${(p.y / state.height) * 100}%` }
})
const showPointer = computed(() => control.value === 'agent' && Boolean(state.pointer?.visible) && pointerStyle.value !== null)

const canvasLabel = computed(() =>
  control.value === 'user' ? t('rdp.view.canvasControl', { name: props.tab.name }) : t('rdp.view.canvasViewOnly', { name: props.tab.name }),
)
const problemText = computed(() => (state.problem ? errorText(t, te, state.problem) : ''))

onMounted(() => {
  if (stage.value && typeof ResizeObserver === 'function') {
    observer = new ResizeObserver(measure)
    observer.observe(stage.value)
  }
  if (canvas.value) void desktop.start(canvas.value)
  if (psShown.value) desktop.instead = () => powershellPart.value?.focus()
  desktop.setVisible(props.shown && !psShown.value)
  if (props.active) takeKeyboard()
})
onBeforeUnmount(() => observer?.disconnect())

// A tab that becomes visible draws again; the tab that is worked in takes the keyboard (pane-keyboard.ts), as a terminal
// tab does. `from`: the panel whose own controls keep it.
function takeKeyboard(from: HTMLElement | null = null): void {
  requestAnimationFrame(() => {
    measure()
    if (props.active && mayTakeKeyboard(from)) desktop.focus()
  })
}
watch(
  () => [props.shown, props.active] as const,
  ([shown, active]) => {
    desktop.setVisible(shown && !psShown.value)
    if (active) takeKeyboard(panel.value)
  },
)

// The control went back to the agents (from here, the sessions panel or an agent): the keys still pressed are let go.
watch(control, (now, before) => {
  if (before === 'user' && now !== 'user') desktop.releaseAll()
})

/** Takes control and gives the keyboard to the desktop, so typing can start at once. */
async function take(): Promise<void> {
  await takeControl(props.tab)
  await nextTick()
  if (!state.problem) desktop.focus()
}
/** The bar's button goes away with the control: the desktop keeps the keyboard, and Ctrl+F6 leaves it. */
async function giveBack(): Promise<void> {
  await giveBackControl(props.tab)
  await nextTick()
  if (!state.problem) desktop.focus()
}

/** Sends a combination and gives the keyboard back to the desktop, where the user goes on typing. */
function sendCombo(name: string): void {
  desktop.combo(name)
  desktop.focus()
}
</script>

<template>
  <section
    v-show="shown"
    ref="panel"
    v-more="psShown"
    class="term-panel desktop-panel"
    role="tabpanel"
    :data-part="powershell ? (psShown ? 'powershell' : 'desktop') : undefined"
    :aria-labelledby="`tabbtn-${tab.key}`"
    :data-testid="`panel-${tab.key}`"
    :data-control="control"
  >
    <slot />
    <div class="term-bar" :data-tone="barTone" data-testid="desktop-bar" :data-control="control">
      <div v-if="powershell" class="segmented-buttons desktop-parts" role="group" :aria-label="t('powershell.part.label')" data-testid="desktop-parts">
        <button v-for="p in PARTS" :key="p.testid" type="button" class="btn btn-sm" :aria-pressed="psShown === p.shown" :data-testid="p.testid" @click="showPart(p.shown)"><Icon name="check" />{{ t(p.label) }}</button>
      </div>
      <template v-if="ended">
        <Icon name="power" />
        <span class="term-bar-text" data-testid="desktop-ended">{{ t(state.code === 'view_message_invalid' ? 'desktop.viewClosed' : 'rdp.view.ended', { name: tab.name }) }}</span>
        <button v-tip="withKeys(t('terminal.close'), 'closeTab')" type="button" class="btn btn-sm term-bar-end" data-testid="desktop-close" @click="closeTab(tab.key)">
          <Icon name="x" />{{ t('rdp.view.close') }}
        </button>
      </template>
      <CoreElsewhere v-else-if="away" :core="desktop.core" embedded />
      <template v-else-if="control === 'user'">
        <Icon name="keyboard" />
        <span class="term-bar-text" data-testid="desktop-control-user" :data-person="personHeld ? (row?.person?.request ? 'requested' : 'yours') : personDelegated ? 'delegated' : undefined">
          <template v-if="personHeld && row?.person?.request"><strong>{{ t('person.bar.requestedTitle') }}</strong> <span class="desktop-bar-more">{{ t('person.bar.requested') }}</span></template>
          <template v-else-if="personHeld"><strong>{{ t('person.bar.yoursTitle') }}</strong> <span class="desktop-bar-more">{{ t(`person.bar.yours.${tab.kind}`, { name: tab.name }) }}</span></template>
          <template v-else-if="personDelegated"><strong>{{ t('person.bar.delegatedTitle', { agent: personAgent }) }}</strong> <span class="desktop-bar-more">{{ t(`person.bar.paused.${tab.kind}`) }}</span></template>
          <template v-else><strong>{{ t('rdp.view.userTitle') }}</strong> <span class="desktop-bar-more">{{ byAgent ? t('rdp.view.userByAgent', { name: tab.name }) : t('rdp.view.user', { name: tab.name }) }}</span></template>
        </span>
        <div class="term-bar-end desktop-actions">
          <div v-show="!psShown" ref="keysBar" class="desktop-keys" role="toolbar" :aria-label="t('rdp.view.keys')" data-testid="desktop-keys">
            <span class="desktop-keys-label" aria-hidden="true">{{ t('rdp.view.send') }}</span>
            <button
              v-for="c in COMBOS"
              :key="c.name"
              type="button"
              class="btn btn-sm"
              :aria-label="t('rdp.view.sendCombo', { keys: c.label })"
              data-testid="desktop-combo"
              :data-combo="c.name"
              @click="sendCombo(c.name)"
            >{{ c.label }}</button>
          </div>
          <button v-if="!personHeld" v-tip="withKeys(t('sessions.control.giveBack'), 'desktopControl')" type="button" class="btn btn-sm" :class="{ 'btn-primary': !personDelegated }" data-testid="desktop-give-back" aria-keyshortcuts="Control+Shift+D" @click="giveBack()">
            <Icon name="play" />{{ t('sessions.control.giveBack') }}
          </button>
          <button v-if="personDelegated" type="button" class="btn btn-sm btn-primary" data-testid="person-take-back" @click="takeBack()"><Icon name="arrowLeft" />{{ t('person.takeBack') }}</button>
        </div>
      </template>
      <template v-else-if="control === 'agent'">
        <Icon name="eye" />
        <span class="term-bar-text" data-testid="desktop-control-agent" :data-person="personDelegated ? 'delegated' : undefined">
          <template v-if="personDelegated"><strong>{{ t('person.bar.delegatedTitle', { agent: personAgent }) }}</strong> <span class="desktop-bar-more">{{ t(`person.bar.delegated.${tab.kind}`, { name: tab.name }) }}</span></template>
          <template v-else><strong>{{ t('rdp.view.agentTitle') }}</strong> <span class="desktop-bar-more">{{ t('rdp.view.agent', { name: tab.name }) }}</span></template>
        </span>
        <span class="term-bar-end desktop-actions">
          <button v-tip="withKeys(t('sessions.control.take'), 'desktopControl')" type="button" class="btn btn-sm" data-testid="desktop-take" aria-keyshortcuts="Control+Shift+D" @click="take()">
            <Icon name="keyboard" />{{ t('sessions.control.take') }}
          </button>
          <button v-if="personDelegated" type="button" class="btn btn-sm btn-primary" data-testid="person-take-back" @click="takeBack()"><Icon name="arrowLeft" />{{ t('person.takeBack') }}</button>
        </span>
      </template>
      <template v-else>
        <Icon name="monitor" />
        <span class="term-bar-text">{{ t('rdp.view.opening', { name: tab.name }) }}</span>
      </template>
    </div>
    <!-- The same warning as over a terminal (PersonBar.vue): before anything is typed on this desktop. -->
    <p v-if="row?.person?.host_differs && !ended && !away" class="term-bar" data-tone="danger" role="alert" data-testid="desktop-host-differs"><Icon name="alert" /><span class="term-bar-text">{{ t('person.hostDiffers') }}</span></p>
    <HandoverQuestion v-if="personAsked && !ended" :key="`${personAsked.core}:${personAsked.id}`" :q="personAsked" place="tab" />
    <p v-if="problemText" class="term-status" data-tone="danger" role="alert" data-testid="desktop-problem"><Icon name="alert" /><span>{{ problemText }}</span></p>
    <PowerShellPanel v-if="powershell" v-show="psShown" ref="powershellPart" :tab="tab" :session="powershell" :shown="shown && psShown" :active="active && psShown" :control="control" :ended="ended" :away="away" @desktop="showPart(false)" />
    <div v-show="!psShown" ref="stage" class="desktop-stage" data-testid="desktop-stage">
      <div
        class="desktop-frame"
        :data-own="personHeld || undefined"
        :data-control="control"
        :data-ended="ended"
        :style="fit.width ? { inlineSize: `${fit.width}px`, blockSize: `${fit.height}px` } : undefined"
      >
        <canvas
          ref="canvas"
          class="desktop-canvas"
          tabindex="0"
          :role="control === 'user' ? 'application' : 'img'"
          :aria-label="canvasLabel"
          :aria-describedby="`desktop-foot-${tab.key}`"
          :aria-keyshortcuts="personHeld ? 'Control+Alt+End' : control === 'user' ? 'Control+Shift+D Control+Alt+End' : 'Control+Shift+D'"
          :data-control="control"
          data-testid="desktop-canvas"
        ></canvas>
        <span v-if="showPointer" class="desktop-pointer" :style="pointerStyle ?? undefined" aria-hidden="true" data-testid="desktop-pointer">
          <svg viewBox="0 0 16 22" focusable="false"><path d="M1 1v17l4.5-4.2 3 6.7 3-1.4-3-6.6H15z" /></svg>
        </span>
      </div>
      <LinkState v-if="!ended" variant="mark" :core="desktop.core" />
      <div v-if="state.status === 'starting'" class="desktop-overlay">
        <LoadingState :label="t('rdp.view.opening', { name: tab.name })" :text="t('rdp.view.opening', { name: tab.name })" />
      </div>
    </div>
    <p v-if="state.status === 'error' && state.error" class="term-status" data-tone="danger" role="alert">
      <Icon name="alert" /><span data-testid="desktop-error">{{ errorText(t, te, state.error) }}</span>
    </p>
    <DesktopEnd v-else-if="ended && (state.code || state.reason)" :code="state.code" :reason="state.reason" />
    <p v-show="!psShown" :id="`desktop-foot-${tab.key}`" class="desktop-foot" data-testid="desktop-foot">
      <span v-if="state.width" data-testid="desktop-size">{{
        fit.scale < 1
          ? t('rdp.view.sizeScaled', { width: state.width, height: state.height, percent })
          : t('rdp.view.size', { width: state.width, height: state.height })
      }}</span>
      <!-- With the keyboard in the other of two tabs neither the keys nor the shortcut of the control come here. -->
      <span v-if="back && control === 'user'" data-testid="desktop-keyboard-other">{{ t('split.keyboardOther', { back }) }}</span>
      <span v-else-if="control === 'user'">{{ personHeld ? t('rdp.view.hintOwn', { leave: keysOf('nextRegion') }) : t('rdp.view.hintUser', { giveBack: keysOf('desktopControl'), leave: keysOf('nextRegion') }) }}</span>
      <span v-else-if="control === 'agent' && !back">{{ t('rdp.view.hintAgent', { take: keysOf('desktopControl') }) }}</span>
      <LinkState v-if="!ended" variant="foot" :core="desktop.core" />
    </p>
  </section>
</template>
