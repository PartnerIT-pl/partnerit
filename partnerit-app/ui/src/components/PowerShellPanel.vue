<script setup lang="ts">
// The PowerShell of an RDP session, in the session's tab in place of the desktop (DesktopPanel.vue, job-0mrf): what PartnerIT
// runs there, by whom and with what result, and the person's own command line. The tab's bar above stays, because the control
// it takes and gives back is the control of this part too.
//
// From top to bottom: how PowerShell stands, the commands from the oldest to the newest, and the place to act. That place holds
// one thing at a time: the command line while the person has control and PowerShell runs, else a sentence that says what is
// missing and how to get it. The list follows what happens while its end is in view; once the person has scrolled up it stays
// where they read, and a button leads back to the end. The list is no live region, or a screen reader would read every
// command of an agent: only the ends of the person's own commands are announced.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreRow, coreSupports } from '../cores'
import { keysOf } from '../keyboard'
import { announce } from '../notify'
import { leavesText, refusedWithoutControl, waitingCount } from '../powershell-log'
import type { PowerShellSession } from '../powershell-session'
import { canStart, entryWords, powershellError, runs, stateIcon, stateWords } from '../powershell-text'
import { app } from '../state'
import { sessionOfTab, takeControl, type DesktopTab } from '../workspace'
import CoreTooOld from './CoreTooOld.vue'
import PowerShellCommand from './PowerShellCommand.vue'
import PowerShellPassword from './PowerShellPassword.vue'
import PowerShellStart from './PowerShellStart.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{
  tab: DesktopTab
  session: PowerShellSession
  /** The tab and this part of it are on the screen; `active`: the tab is also the one that is worked in. */
  shown: boolean
  active: boolean
  control: 'user' | 'agent' | 'none'
  ended: boolean
  away: boolean
}>()
const emit = defineEmits<{ desktop: [] }>()
const { t, te } = useI18n()
const ps = props.session
const state = ps.state

const row = computed(() => sessionOfTab(props.tab))
const core = computed(() => coreRow(ps.core ?? app.state?.active_core))
const tooOld = computed(() => state.tooOld || !coreSupports(core.value, 'rdp_powershell_view'))
/** The session's row says it first; a tab of another core has only the last page. */
const view = computed(() => (props.ended ? null : (row.value?.powershell ?? state.view)))
const starting = computed(() => state.starting || view.value?.state === 'starting')
const running = computed(() => runs(view.value) && !starting.value)
/** What stands under the list. */
const place = computed<'none' | 'starting' | 'stopped' | 'watching' | 'line'>(() => {
  if (props.ended || props.away || !view.value || props.control === 'none') return 'none'
  if (starting.value) return 'starting'
  if (!running.value) return 'stopped'
  return props.control === 'user' ? 'line' : 'watching'
})
const waiting = computed(() => waitingCount(state))
const problem = computed(() => (state.problem ? powershellError(t, te, state.problem) : ''))
/** What only the desktop can put right. */
const lookAtDesktop = computed(() => ['worker_not_started', 'worker_not_entered', 'worker_disabled'].includes(String((state.problem?.data as { kind?: string } | undefined)?.kind)))

// ---- the list stays at its end while the person is there, and still when they are not

const list = ref<HTMLElement | null>(null)
const atEnd = ref(true)
let observer: ResizeObserver | null = null
function onScroll(): void {
  const el = list.value
  if (el?.clientHeight) atEnd.value = el.scrollHeight - el.scrollTop - el.clientHeight < 24
}
function toEnd(): void {
  atEnd.value = true
  if (list.value) list.value.scrollTop = list.value.scrollHeight
}
/** Before the list changes: where the first command in view stands. After it: put it back there. */
function hold(): () => void {
  const el = list.value
  if (!el || atEnd.value) return toEnd
  const top = el.getBoundingClientRect().top
  const first = [...el.querySelectorAll<HTMLElement>('[data-number]')].find((li) => li.getBoundingClientRect().bottom > top)
  if (!first) return () => {}
  const { number } = first.dataset
  const offset = first.getBoundingClientRect().top
  return () => {
    const now = el.querySelector(`[data-number="${number}"]`)
    if (now) el.scrollTop += now.getBoundingClientRect().top - offset
  }
}
watch(
  () => state.entries,
  (now, before) => {
    const back = hold()
    void nextTick(() => {
      back()
      onScroll()
    })
    // The end of the person's own commands, while they are here: they look at the line they type in, not at the list.
    if (!props.active) return
    for (const e of now) {
      if (e.by.kind !== 'person' || e.kind !== 'command' || e.state === 'waiting' || e.state === 'running') continue
      const old = before.find((b) => b.number === e.number && b.job === e.job)
      if (old && (old.state === 'waiting' || old.state === 'running')) announce(t('powershell.said', { state: entryWords(t, e).text }))
    }
  },
)

// An ended session is asked nothing more: the next session of its name has a PowerShell of its own.
watch(() => props.ended, (ended) => ended && ps.ended(), { immediate: true })
watch(() => props.shown && !props.ended, (reads) => ps.setVisible(reads), { immediate: true })
onMounted(() => {
  if (typeof ResizeObserver !== 'function' || !list.value) return
  // The list gets smaller as the command line grows, and has a size again when the part is shown.
  observer = new ResizeObserver(() => atEnd.value && toEnd())
  observer.observe(list.value)
})
onBeforeUnmount(() => {
  observer?.disconnect()
  ps.setVisible(false)
})

// ---- the command line

const line = ref<HTMLTextAreaElement | null>(null)
const password = ref(false)
/** What the password form did, until the next command. */
const set = ref('')

/** The keyboard's place in this part: the command line, else the list. */
function focus(): void {
  // In a small window at large text the tab scrolls as a whole: the line comes into view with the keyboard.
  if (line.value) line.value.focus()
  else list.value?.focus({ preventScroll: true })
}
defineExpose({ focus })
function grow(): void {
  const el = line.value
  if (!el) return
  el.style.blockSize = 'auto'
  el.style.blockSize = `${el.scrollHeight + el.offsetHeight - el.clientHeight}px`
}
watch(() => state.line, () => nextTick(grow))
watch(line, (el) => el && grow())

async function run(): Promise<void> {
  if (!state.line.trim()) return
  set.value = ''
  toEnd()
  await ps.run(state.line)
}
async function recall(command: string | null): Promise<void> {
  if (command === null) return
  state.line = command
  await nextTick()
  line.value?.setSelectionRange(command.length, command.length)
}
function onKey(e: KeyboardEvent): void {
  if (e.isComposing || e.ctrlKey || e.altKey || e.metaKey) return
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault()
    if (!e.repeat) void run()
    return
  }
  if (e.shiftKey || (e.key !== 'ArrowUp' && e.key !== 'ArrowDown')) return
  const el = e.target as HTMLTextAreaElement
  if (!leavesText(el.value, el.selectionStart, el.selectionEnd, e.key)) return
  const command = e.key === 'ArrowUp' ? ps.history.older(state.line) : ps.history.newer()
  if (command === null) return
  e.preventDefault()
  void recall(command)
}
/** The person typed: the next arrow starts at the newest command again. */
function onInput(): void {
  ps.history.reset()
}

// The line goes away with the control or with its PowerShell; the keyboard stays in this part, on the list.
watch(place, (_now, before) => {
  if (before !== 'line') return
  password.value = false
  const here = document.activeElement === line.value
  void nextTick(() => here && props.active && focus())
}, { flush: 'pre' })

// "Take control first" is answered by taking it, wherever that was done: in the bar, with the shortcut or by a start.
watch(() => props.control, (now) => {
  if (now === 'user' && refusedWithoutControl(state.problem)) state.problem = null
})

// ---- starting

const part = ref<HTMLElement | null>(null)

async function start(): Promise<void> {
  state.asking = false
  state.problem = null
  set.value = ''
  // The keyboard waits in this part, on the list. A start can take half a minute: if the person takes the keyboard elsewhere
  // meanwhile, to the approval panel for example, it stays there, or the Enter meant for it would run what stands on the line.
  await nextTick()
  if (props.active) list.value?.focus({ preventScroll: true })
  if (props.control !== 'user') {
    await takeControl(props.tab)
    if (props.tab.desktop.state.problem) return
  }
  await ps.start()
  await nextTick()
  const at = document.activeElement
  const here = !at || at === document.body || Boolean(part.value?.contains(at))
  if (props.active && here && !document.querySelector('dialog:modal')) focus()
}
function passwordSet(variable: string): void {
  password.value = false
  set.value = t('powershell.passwordSet', { variable })
  announce(set.value)
  void nextTick(focus)
}
</script>

<template>
  <div ref="part" class="ps-view" data-testid="powershell-view" :data-place="place">
    <div v-if="tooOld && core" class="ps-too-old"><CoreTooOld :core="core" /></div>
    <template v-else>
      <div class="ps-head">
        <p v-if="view" class="ps-state" data-testid="powershell-state" :data-state="starting ? 'starting' : view.state">
          <Icon :name="starting ? 'refresh' : stateIcon(view)" />
          <span><strong>PowerShell:</strong> <PlainText :text="starting ? t('powershell.state.starting') : stateWords(t, view, ps.core)" /><template v-if="waiting"> · {{ t('powershell.waiting', { n: waiting }) }}</template></span>
        </p>
        <p v-else class="ps-state"><strong>PowerShell</strong></p>
        <button v-if="running && !away && control !== 'none'" type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="powershell-new" @click="state.asking = true"><Icon name="refresh" />{{ t('powershell.startNew') }}</button>
      </div>

      <div class="ps-list-frame">
        <div ref="list" class="ps-list" tabindex="0" role="region" :aria-label="t('powershell.list', { name: tab.name })" data-testid="powershell-list" @scroll.passive="onScroll">
          <p v-if="state.error && !ended" class="message" data-tone="danger" role="alert" data-testid="powershell-error">
            <Icon name="alert" /><span>{{ powershellError(t, te, state.error) }}</span>
            <button type="button" class="btn btn-sm" @click="ps.read()">{{ t('powershell.again') }}</button>
          </p>
          <LoadingState v-else-if="!state.loaded && !ended" :label="t('powershell.loading')" :text="t('powershell.loading')" />
          <p v-else-if="!state.entries.length && !ended" class="ps-empty" data-testid="powershell-empty">{{ t('powershell.empty') }}</p>
          <p v-if="state.earlier" class="ps-earlier">
            <!-- A session that has ended is not known to the core any more: there is nothing to ask for. -->
            <template v-if="state.allRead || ended">{{ t('powershell.earlierGone') }}</template>
            <button v-else type="button" class="btn btn-sm btn-quiet" data-testid="powershell-earlier" @click="ps.readEarlier()"><Icon name="arrowUp" />{{ t('powershell.earlier') }}</button>
          </p>
          <ol v-if="state.entries.length" class="ps-entries">
            <PowerShellCommand v-for="e in state.entries" :key="`${e.number}:${e.job}`" :entry="e" :core="ps.core" />
          </ol>
        </div>
        <button v-if="!atEnd" type="button" class="btn btn-sm ps-to-end" data-testid="powershell-to-end" @click="toEnd(), focus()"><Icon name="chevronDown" />{{ t('powershell.toEnd') }}</button>
      </div>

      <div v-if="place !== 'none'" class="ps-place">
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="powershell-problem">
          <Icon name="alert" /><span>{{ problem }}</span>
          <button v-if="lookAtDesktop" type="button" class="btn btn-sm" @click="emit('desktop')"><Icon name="monitor" />{{ t('powershell.showDesktop') }}</button>
        </p>
        <LoadingState v-if="place === 'starting'" :label="t('powershell.starting')" :text="t('powershell.starting')" />
        <template v-else-if="place === 'stopped' && view">
          <div class="ps-row">
            <p class="field-hint">{{ t(`powershell.stopped.${view.reason === 'no_drive' ? 'no_drive' : view.state}`) }}</p>
            <button v-if="canStart(view)" type="button" class="btn btn-sm" :class="{ 'btn-primary': control === 'user' }" aria-haspopup="dialog" data-testid="powershell-start-open" @click="state.asking = true"><Icon name="play" />{{ t('powershell.startOpen') }}</button>
          </div>
        </template>
        <p v-else-if="place === 'watching'" class="field-hint ps-watching" data-testid="powershell-watching"><Icon name="eye" /><span>{{ t('powershell.watching', { button: t('sessions.control.take'), keys: keysOf('desktopControl') }) }}</span></p>
        <form v-else-if="place === 'line'" class="ps-form" @submit.prevent="run()">
          <p v-if="set" class="field-hint ps-watching" data-testid="powershell-password-set"><Icon name="lock" /><span>{{ set }}</span></p>
          <label :for="`ps-line-${tab.key}`">{{ t('powershell.line.label') }}</label>
          <textarea
            :id="`ps-line-${tab.key}`"
            ref="line"
            v-model="state.line"
            class="input ps-line"
            rows="1"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            :aria-describedby="`ps-keys-${tab.key} ps-input-${tab.key}`"
            data-testid="powershell-line"
            @keydown="onKey"
            @input="onInput"
          ></textarea>
          <div class="ps-row">
            <p :id="`ps-keys-${tab.key}`" class="field-hint">{{ t('powershell.line.keys') }}</p>
            <div class="ps-buttons">
              <button type="button" class="btn btn-sm" aria-haspopup="dialog" data-testid="powershell-password-open" @click="password = true"><Icon name="key" />{{ t('powershell.password.open') }}</button>
              <button type="submit" class="btn btn-sm btn-primary" :aria-disabled="!state.line.trim() || undefined" data-testid="powershell-run"><Icon name="play" />{{ t('powershell.line.run') }}</button>
            </div>
          </div>
          <p v-if="view?.state === 'busy'" class="field-hint" data-testid="powershell-busy-hint">{{ t('powershell.line.busy', { button: t('powershell.startNew') }) }}</p>
          <p :id="`ps-input-${tab.key}`" class="field-hint">
            {{ t('powershell.line.noInput') }}
            <button type="button" class="btn-link" data-testid="powershell-to-desktop" @click="emit('desktop')">{{ t('powershell.showDesktop') }}</button>
          </p>
        </form>
      </div>
    </template>
    <PowerShellStart v-if="state.asking && view && active && canStart(view)" :host="row?.host ?? tab.name" :view="view" :core="ps.core" :takes-control="control !== 'user'" @cancel="state.asking = false" @confirm="start()" />
    <PowerShellPassword v-if="password && place === 'line' && active" :session="ps" @close="password = false" @done="passwordSet" />
  </div>
</template>
