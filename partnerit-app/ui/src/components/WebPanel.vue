<script setup lang="ts">
// The page of a web session in a tab (the sessions panel's "Show page"). The page is a picture of the application's own
// browser on the desktop view's transport (src-tauri/src/web_view.rs), so it is shown like a remote desktop
// (DesktopPanel.vue): the same bar that says who has control, the same frame while the user has it, the same keyboard
// model (Ctrl+Shift+D takes and gives back control, Ctrl+F6 leaves the page). What a browser draws around a page is
// drawn here, quietly, in the window's own controls:
//   - the address line: Back and the address, read-only while the agents drive (it can be selected and copied),
//     editable while the user has control (Enter opens the address; a site the user types needs no question);
//   - the page's tabs, when there are several or the user has control: one toolbar (ui-components/toolbar: one tab stop,
//     arrow keys), the current tab marked by a line and by aria-current, not by colour alone; selecting, closing and
//     opening a tab only while the user has control;
//   - the page's script dialog (alert, confirm, prompt, leaving the page), which is not in the picture: a bar above the
//     page with its text, answered here while the user has control;
//   - the open list of a drop-down (`<select>`), which is not in the picture either: after the user's click the window
//     asks the page whether a list opened and draws its own listbox over the select (the ARIA listbox pattern with
//     aria-activedescendant: arrows, Home, End, type-ahead, Enter chooses, Escape closes; placed below the select, or
//     above it when there is no room);
//   - the agent's request to the user (`tmux_web_ask_user`) that the user chose to do in the page: its words above the
//     page, "Refuse" next to them, and giving control back is the answer "done";
//   - the downloads the session keeps on the core, each with "Save to this computer" (WebDownloads.vue);
//   - why the page was not opened when its certificate was not accepted, where the page would be (WebCertificateNotice.vue);
//   - the tunnel the panel is reached through (job-2ona, web-ways.ts), after the address: its kind in a word, the whole
//     line (what it goes through and what it reaches) in the tooltip and in the address's description.
// The page follows the panel's size: the browser's viewport is set to the stage's size, so the picture is drawn 1:1.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApiError, type WebSelect, type WebTabs } from '../api'
import { vCard } from '../scroll-ends'
import { askedInPage, services, userHasControl } from '../services'
import { errorText } from '../text'
import { keysBack, keysOf, withKeys } from '../keyboard'
import { mayTakeKeyboard } from '../pane-keyboard'
import { useRoving } from '../roving'
import { closeTab, elsewhere, giveBackControl, sessionOfTab, takeControl, type DesktopTab } from '../workspace'
import CoreElsewhere from './CoreElsewhere.vue'
import HandoverQuestion from './HandoverQuestion.vue'
import { isKept } from '../session-control'
import { delegated, heldByPerson, personApi, questionFor } from '../person-sessions'
import { holderWords } from '../person-text'
import DesktopEnd from './ui/DesktopEnd.vue'
import Icon from './ui/Icon.vue'
import LinkState from './LinkState.vue'
import LoadingState from './ui/LoadingState.vue'
import PlainText from './ui/PlainText.vue'
import WebCertificateNotice from './WebCertificateNotice.vue'
import WebDownloads from './WebDownloads.vue'
import { rowTunnel, tunnelLine } from '../web-ways'

/** `shown`: on screen, alone or beside another tab; `active`: the tab that is worked in. */
const props = defineProps<{ tab: DesktopTab; shown: boolean; active: boolean }>()
const { t, te } = useI18n()
const desktop = props.tab.desktop
/** The core of the session: every command of this view names it. */
const core = desktop.core
const state = desktop.state
const canvas = ref<HTMLCanvasElement | null>(null)
const panel = ref<HTMLElement | null>(null)
const stage = ref<HTMLElement | null>(null)
const tabsBar = ref<HTMLElement | null>(null)
const address = ref<HTMLInputElement | null>(null)
const list = ref<HTMLElement | null>(null)
const prompt = ref<HTMLInputElement | null>(null)

const row = computed(() => sessionOfTab(props.tab))
/** The tunnel the panel is reached through, and its line in words. */
const through = computed(() => (row.value ? rowTunnel(row.value) : null))
const throughText = computed(() => (through.value ? tunnelLine(t, through.value) : ''))
const page = computed(() => row.value?.web ?? null)
// A view of a core that is not the active one: the picture goes on, but its session's row (control, end) is that core's,
// so the bar says where the core is and nothing about control is offered (CoreElsewhere.vue).
const away = computed(() => elsewhere(desktop.core))
const ended = computed(() => state.status === 'ended' || isKept(row.value) || (state.status === 'running' && !row.value && !away.value))
const control = computed<'user' | 'agent' | 'none'>(() => (ended.value || away.value || state.status !== 'running' ? 'none' : userHasControl(row.value) ? 'user' : 'agent'))
const byAgent = computed(() => row.value?.paused?.by === 'agent')
// The person's own web panel (design direct-connect.md 4.2, 6.4): theirs from the start, with nobody to give control
// back to; once handed over, like an agent's page, plus Take back. An agent's question for it waits under the bar.
const personHeld = computed(() => heldByPerson(row.value))
/** The keyboard is in the other of two tabs: the shortcut that brings it here. */
const keyBack = computed(() => keysBack(props.tab.key))
const personDelegated = computed(() => delegated(row.value))
const personAgent = computed(() => holderWords(t, personDelegated.value ? row.value?.person?.delegate : row.value?.person?.request, desktop.core))
const personAsked = computed(() => questionFor('web', props.tab.name, desktop.core))
/** Amber only while agents wait for the person; the person's own session is an ordinary state (PersonBar.vue). */
const barTone = computed(() => (control.value !== 'user' ? 'neutral' : !personHeld.value ? 'warning' : row.value?.person?.request ? 'info' : 'neutral'))
async function takeBack(): Promise<void> {
  state.problem = null
  try {
    await personApi.takeBack('web', props.tab.name, desktop.core)
    desktop.focus()
  } catch (e) {
    state.problem = asApiError(e)
  }
}
const asked = computed(() => askedInPage(props.tab.name, core))
// The tabs and the full address of the current one come from `web_tabs`, read again whenever the session's row changes
// (the window sends the rows after every change, also after the user's own navigation); until the first answer, and if
// it fails, the row's tabs (origin and path only) stand in.
const tabsRead = ref<WebTabs | null>(null)
let lastRead = 0
async function readTabs(): Promise<void> {
  if (!row.value) return
  const mine = ++lastRead
  const read = await api.webTabs(props.tab.name, core).catch(() => null)
  // Reads can overlap and answer out of order: only the newest one counts.
  if (mine === lastRead) tabsRead.value = read
}
watch(() => row.value, readTabs, { immediate: true })
const tabs = computed(() => {
  const read = tabsRead.value
  if (!read) return page.value?.tabs ?? []
  return read.tabs.map((x) => ({ ...x, current: x.tab === read.active }))
})
/** The current tab's address: the full one from `web_tabs`, else the row's origin and path. */
const currentUrl = computed(() => tabs.value.find((x) => x.current)?.url ?? page.value?.url ?? '')
const showTabs = computed(() => !ended.value && (tabs.value.length > 1 || control.value === 'user'))
const dialog = computed(() => (ended.value ? null : (page.value?.dialog ?? null)))
/** A refused page action in words: the kinds of `session_failed` the user's navigation gives have texts of their own. */
function webErrorText(e: ApiError): string {
  const kind = e.code === 'session_failed' ? String(e.data?.kind ?? '') : ''
  return kind && te(`web.error.${kind}`) ? t(`web.error.${kind}`) : errorText(t, te, e)
}
const problemText = computed(() => (state.problem ? webErrorText(state.problem) : ''))
const canvasLabel = computed(() =>
  control.value === 'user' ? t('web.view.canvasControl', { name: props.tab.name }) : t('web.view.canvasViewOnly', { name: props.tab.name }),
)

useRoving(tabsBar, { items: 'button', focusgroup: 'toolbar wrap' })

/** A page action of the user: shown above the page when it is refused (`not_in_control`, a stale tab, ...). */
async function act(fn: () => Promise<unknown>): Promise<boolean> {
  state.problem = null
  try {
    await fn()
    return true
  } catch (e) {
    state.problem = asApiError(e)
    return false
  }
}

// ---- the address

/** What the field shows while the user does not edit it: the page's address (origin and path). */
const typed = ref('')
const editing = ref(false)
/** An address the user opened is on its way: the field keeps it until the navigation has ended. */
let opening = false
/**
 * The field shows the current address after every read of the tabs, not only when that address changes (job-x8tv). After
 * the user opened an address, the field held the typed text; when the reads never showed another address in between
 * (an older read that would have shown the opened page was dropped for a newer one), Back to the page before changed
 * nothing the field followed, and it kept the typed address although the page was back.
 */
function followPage(): void {
  if (!editing.value && !opening) typed.value = currentUrl.value
}
watch([currentUrl, tabsRead], followPage, { immediate: true })
watch(control, (c) => {
  if (c !== 'user') {
    editing.value = false
    typed.value = currentUrl.value
  }
})

/** An address without a scheme is opened over HTTPS, as a browser does. */
const withScheme = (v: string) => (/^[a-z][a-z0-9+.-]*:/i.test(v) ? v : `https://${v}`)

async function go(): Promise<void> {
  const v = typed.value.trim()
  if (control.value !== 'user' || !v) return
  editing.value = false
  opening = true
  let ok = false
  try {
    ok = await act(() => api.webUserNavigate(props.tab.name, withScheme(v), core))
  } finally {
    opening = false
  }
  // Where the page is now (a redirect, or a refusal that kept the page before), not the typed text.
  followPage()
  void readTabs()
  if (ok) desktop.focus()
}

function resetAddress(): void {
  editing.value = false
  typed.value = currentUrl.value
  desktop.focus()
}

const back = () => control.value === 'user' && void act(() => api.webUserBack(props.tab.name, core))

// ---- the page's tabs

const tabTitle = (x: { title: string; url: string }) => x.title || x.url || t('web.tabs.untitled')
const selectTab = (tab: string) => control.value === 'user' && void act(() => api.webUserTabSelect(props.tab.name, tab, core))
const closePageTab = (tab: string) => control.value === 'user' && void act(() => api.webUserTabClose(props.tab.name, tab, core))
const newPageTab = () => control.value === 'user' && void act(() => api.webUserTabNew(props.tab.name, null, core))

// ---- the page's script dialog

/** The site of an address: its host, with the scheme when it is not https. */
function siteOf(url: string): string {
  const u = URL.canParse(url) ? new URL(url) : null
  return !u || u.origin === 'null' ? url : u.protocol === 'https:' ? u.host : u.origin
}
/** Whose question it is: any tab of the session can ask, also one behind the page in the picture. The core names a site that is
 *  not the page's; an older core says nothing, which leaves it open as soon as there are several tabs. The tabs are those of the same reading as the dialog. */
const dialogFrom = computed(() => {
  const d = dialog.value
  if (!d) return null
  const all = page.value?.tabs ?? []
  if (d.origin) return { which: 'other', site: siteOf(d.origin) }
  if (d.number !== undefined || all.length < 2) return { which: 'shown', site: siteOf(all.find((x) => x.current)?.url || page.value?.origin || '') }
  return { which: 'unknown', site: [...new Set(all.map((x) => siteOf(x.url)))].join(', ') }
})

watch(
  () => [dialog.value?.kind, dialog.value?.message, dialog.value?.number, control.value] as const,
  async () => {
    if (dialog.value?.kind !== 'prompt' || control.value !== 'user') return
    await nextTick()
    if (prompt.value) prompt.value.value = dialog.value.default_prompt
  },
  { immediate: true },
)

async function answerDialog(accept: boolean): Promise<void> {
  const d = dialog.value
  if (!d || control.value !== 'user') return
  const text = d.kind === 'prompt' && accept ? (prompt.value?.value ?? '') : undefined
  if (prompt.value) prompt.value.value = ''
  if (await act(() => api.webDialogAnswer(props.tab.name, accept, text, core, d.number))) desktop.focus()
}

// ---- the agent's request done in the page

const decline = async () => {
  const q = asked.value
  if (q) await act(() => api.webPromptAnswer(q.id, 'declined', undefined, undefined, q.core))
}

// ---- the window's own drop-down list

const select = ref<WebSelect | null>(null)
const activeIndex = ref(-1)
let selectTimer = 0

/** After the user's click (or a key that opens a list), the page is asked whether a drop-down list opened. */
function checkSelect(): void {
  window.clearTimeout(selectTimer)
  selectTimer = window.setTimeout(async () => {
    if (control.value !== 'user') return
    let s: WebSelect | null = null
    try {
      s = await api.webSelectOptions(props.tab.name, core)
    } catch {
      return
    }
    // A list box (`multiple`) is drawn by the page itself; only a closed drop-down needs the window's list.
    if (!s || s.multiple || !s.options.length || !s.bounds || control.value !== 'user') return
    // In a short window the panel can cut the picture: the whole of it is where the list goes.
    stage.value?.scrollIntoView({ block: 'nearest' })
    look()
    select.value = s
    activeIndex.value = Math.max(0, s.options.findIndex((o) => o.selected))
    await nextTick()
    fitList()
    await nextTick()
    list.value?.focus({ preventScroll: true })
    scrollActive()
  }, 120)
}
desktop.onClick = checkSelect

function onCanvasKey(e: KeyboardEvent): void {
  if (!desktop.interactive) return
  const opens = e.key === 'F4' || (e.altKey && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) || e.key === ' '
  if (opens) checkSelect()
}

/** The part of the picture that is in view, in its own pixels: in a short window the panel scrolls and cuts it. */
const inView = ref({ top: 0, bottom: 0 })
/** The height of the options' box when not all of them fit: whole options only, so none is cut in two. */
const optionsHeight = ref(0)
function look(): void {
  const frame = stage.value?.querySelector('.desktop-frame')?.getBoundingClientRect()
  const panel = stage.value?.closest('.web-panel')?.getBoundingClientRect()
  if (!frame || !panel) return
  inView.value = { top: Math.max(0, panel.top - frame.top), bottom: Math.min(frame.height, panel.bottom - frame.top) }
}
const listPlace = computed(() => {
  const s = select.value
  if (!s?.bounds || !state.width) return null
  const scale = fit.value.scale
  const b = s.bounds
  const { top: first, bottom: last } = inView.value
  const under = (b.y + b.height) * scale
  const below = last - under - 4
  const above = Math.min(b.y * scale, last) - first - 4
  // Below the select, or above it when the room below is short and there is more above (ui-atoms/viewport-aware-dropdowns).
  const least = 10 * parseFloat(getComputedStyle(document.documentElement).fontSize)
  const up = below < least && above > below
  const room = up ? above : below
  // No room for it on either side (a small window at a large text size): over the select, as high as the page in view.
  if (room < Math.min(least, last - first - 8)) return { start: first + 4, end: null, room: last - first - 8 }
  return { start: up ? null : under, end: up ? b.y * scale : null, room }
})
const listStyle = computed(() => {
  const s = select.value
  const p = listPlace.value
  if (!s?.bounds || !p) return undefined
  const scale = fit.value.scale
  const height = fit.value.height || state.height * scale
  return {
    insetInlineStart: `${Math.round(s.bounds.x * scale)}px`,
    minInlineSize: `${Math.round(s.bounds.width * scale)}px`,
    maxBlockSize: `${Math.round(p.room)}px`,
    ...(p.end !== null ? { insetBlockEnd: `${Math.round(height - p.end)}px` } : { insetBlockStart: `${Math.round(p.start!)}px` }),
  }
})
function fitList(): void {
  optionsHeight.value = 0
  void nextTick(() => {
    const box = list.value
    const outer = box?.parentElement
    const option = box?.querySelector('.web-option')?.getBoundingClientRect().height
    if (!box || !outer || !option || !listPlace.value) return
    const room = listPlace.value.room - (outer.offsetHeight - box.offsetHeight)
    if (box.scrollHeight > room) optionsHeight.value = Math.max(1, Math.floor(room / option)) * option
  })
}
const optionId = (i: number) => `web-option-${props.tab.key}-${i}`

function scrollActive(): void {
  void nextTick(() => document.getElementById(optionId(activeIndex.value))?.scrollIntoView({ block: 'nearest' }))
}

function closeList(focusPage = true): void {
  select.value = null
  if (focusPage) desktop.focus()
}

async function choose(i: number): Promise<void> {
  const s = select.value
  const o = s?.options[i]
  if (!s || !o || o.disabled) return
  closeList()
  await act(() => api.webSelectChoose(props.tab.name, s.reference, o.index, core))
}

function move(from: number, step: number): number {
  const opts = select.value?.options ?? []
  for (let i = from + step; i >= 0 && i < opts.length; i += step) if (!opts[i].disabled) return i
  return from
}

let typeahead = ''
let typeaheadTimer = 0
function onListKey(e: KeyboardEvent): void {
  const opts = select.value?.options ?? []
  let next = activeIndex.value
  if (e.key === 'ArrowDown') next = move(next, 1)
  else if (e.key === 'ArrowUp') next = move(next, -1)
  else if (e.key === 'Home') next = move(-1, 1)
  else if (e.key === 'End') next = move(opts.length, -1)
  else if (e.key === 'PageDown') next = Math.min(opts.length - 1, next + 8)
  else if (e.key === 'PageUp') next = Math.max(0, next - 8)
  else if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    void choose(activeIndex.value)
    return
  } else if (e.key === 'Escape') {
    e.preventDefault()
    e.stopPropagation()
    closeList()
    return
  } else if (e.key === 'Tab') {
    closeList(false)
    return
  } else if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) {
    window.clearTimeout(typeaheadTimer)
    typeahead += e.key.toLowerCase()
    typeaheadTimer = window.setTimeout(() => (typeahead = ''), 600)
    const found = opts.findIndex((o, i) => !o.disabled && o.label.toLowerCase().startsWith(typeahead) && (typeahead.length > 1 || i !== activeIndex.value))
    if (found >= 0) next = found
  } else return
  e.preventDefault()
  activeIndex.value = next
  scrollActive()
}

function onDocumentPointer(e: PointerEvent): void {
  if (select.value && !list.value?.parentElement?.contains(e.target as Node)) closeList(false)
}

// ---- scaled to fit, and the page's size following the panel

const fit = ref({ width: 0, height: 0, scale: 1 })
/** The list of a drop-down follows the picture. */
watch(fit, () => {
  if (!select.value) return
  look()
  fitList()
})
const viewport = { width: 0, height: 0 }
let resizeTimer = 0
let observer: ResizeObserver | null = null

function stageSize(): { width: number; height: number } | null {
  const s = stage.value
  if (!s) return null
  const cs = getComputedStyle(s)
  const w = s.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
  const h = s.clientHeight - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom)
  return w < 2 || h < 2 ? null : { width: Math.floor(w), height: Math.floor(h) }
}

function measure(): void {
  const size = stageSize()
  if (!size || !state.width || !state.height) return
  const scale = Math.min(1, size.width / state.width, size.height / state.height)
  fit.value = { width: Math.floor(state.width * scale), height: Math.floor(state.height * scale), scale }
}

/** The browser's viewport becomes the stage's size (in CSS pixels), a moment after the panel stops changing. */
function followPanel(): void {
  window.clearTimeout(resizeTimer)
  resizeTimer = window.setTimeout(() => {
    const size = stageSize()
    if (!size || !props.shown || ended.value || state.status !== 'running') return
    const width = Math.max(50, size.width)
    const height = Math.max(50, size.height)
    if (width === viewport.width && height === viewport.height) return
    viewport.width = width
    viewport.height = height
    void api.webViewResize(props.tab.name, width, height, core).catch(() => {})
  }, 180)
}

function onStageResize(): void {
  measure()
  followPanel()
}

watch(() => [state.width, state.height], measure)
watch(() => state.status, (s) => s === 'running' && followPanel())

const percent = computed(() => Math.round(fit.value.scale * 100))

onMounted(() => {
  if (stage.value && typeof ResizeObserver === 'function') {
    observer = new ResizeObserver(onStageResize)
    observer.observe(stage.value)
  }
  canvas.value?.addEventListener('keydown', onCanvasKey)
  document.addEventListener('pointerdown', onDocumentPointer, true)
  if (canvas.value) void desktop.start(canvas.value)
  desktop.setVisible(props.shown)
  if (props.active) takeKeyboard()
})
onBeforeUnmount(() => {
  observer?.disconnect()
  window.clearTimeout(resizeTimer)
  window.clearTimeout(selectTimer)
  canvas.value?.removeEventListener('keydown', onCanvasKey)
  document.removeEventListener('pointerdown', onDocumentPointer, true)
  desktop.onClick = null
})

// A tab that becomes visible draws again; the tab that is worked in takes the keyboard (pane-keyboard.ts), as a terminal
// tab does.
function takeKeyboard(): void {
  requestAnimationFrame(() => {
    measure()
    followPanel()
    if (props.active && mayTakeKeyboard(panel.value)) desktop.focus()
  })
}
watch(
  () => [props.shown, props.active] as const,
  ([shown]) => {
    desktop.setVisible(shown)
    if (shown) takeKeyboard()
    else closeList(false)
  },
)

// The control went back to the agents: the keys still pressed are let go, and the window's list closes.
watch(control, (now, before) => {
  if (before === 'user' && now !== 'user') {
    desktop.releaseAll()
    closeList(false)
  }
})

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
</script>

<template>
  <section
    v-show="shown"
    ref="panel"
    class="term-panel desktop-panel web-panel"
    role="tabpanel"
    :aria-labelledby="`tabbtn-${tab.key}`"
    :data-testid="`panel-${tab.key}`"
    :data-control="control"
  >
    <slot />
    <!-- Who has control: the same bar as a remote desktop's. -->
    <div class="term-bar" :data-tone="barTone" data-testid="desktop-bar" :data-control="control">
      <template v-if="ended">
        <Icon name="power" />
        <span class="term-bar-text" data-testid="desktop-ended">{{ t(state.code === 'view_message_invalid' ? 'desktop.viewClosed' : 'web.view.ended', { name: tab.name }) }}</span>
        <button v-tip="withKeys(t('terminal.close'), 'closeTab')" type="button" class="btn btn-sm term-bar-end" data-testid="desktop-close" @click="closeTab(tab.key)">
          <Icon name="x" />{{ t('rdp.view.close') }}
        </button>
      </template>
      <CoreElsewhere v-else-if="away" :core="desktop.core" embedded />
      <template v-else-if="control === 'user'">
        <Icon name="keyboard" />
        <span class="term-bar-text" data-testid="desktop-control-user" :data-person="personHeld ? (row?.person?.request ? 'requested' : 'yours') : personDelegated ? 'delegated' : undefined">
          <template v-if="personHeld && row?.person?.request"><strong>{{ t('person.bar.requestedTitle') }}</strong> {{ t('person.bar.requested') }}</template>
          <template v-else-if="personHeld"><strong>{{ t('person.bar.yoursTitle') }}</strong> {{ t('person.bar.yours.web', { name: tab.name }) }}</template>
          <template v-else-if="personDelegated"><strong>{{ t('person.bar.delegatedTitle', { agent: personAgent }) }}</strong> {{ t('person.bar.paused.web') }}</template>
          <template v-else><strong>{{ t('rdp.view.userTitle') }}</strong> {{ byAgent ? t('web.view.userByAgent', { name: tab.name }) : t('web.view.user', { name: tab.name }) }}</template>
        </span>
        <span v-if="!personHeld" class="term-bar-end desktop-actions">
          <button v-tip="withKeys(asked ? t('web.ask.done') : t('sessions.control.giveBack'), 'desktopControl')" type="button" class="btn btn-sm" :class="{ 'btn-primary': !personDelegated }" data-testid="desktop-give-back" aria-keyshortcuts="Control+Shift+D" @click="giveBack()">
            <Icon name="play" />{{ asked ? t('web.ask.done') : t('sessions.control.giveBack') }}
          </button>
          <button v-if="personDelegated" type="button" class="btn btn-sm btn-primary" data-testid="person-take-back" @click="takeBack()"><Icon name="arrowLeft" />{{ t('person.takeBack') }}</button>
        </span>
      </template>
      <template v-else-if="control === 'agent'">
        <Icon name="eye" />
        <span class="term-bar-text" data-testid="desktop-control-agent" :data-person="personDelegated ? 'delegated' : undefined">
          <template v-if="personDelegated"><strong>{{ t('person.bar.delegatedTitle', { agent: personAgent }) }}</strong> {{ t('person.bar.delegated.web', { name: tab.name }) }}</template>
          <template v-else><strong>{{ t('rdp.view.agentTitle') }}</strong> {{ t('web.view.agent', { name: tab.name }) }}</template>
        </span>
        <span class="term-bar-end desktop-actions">
          <button v-tip="withKeys(t('sessions.control.take'), 'desktopControl')" type="button" class="btn btn-sm" data-testid="desktop-take" aria-keyshortcuts="Control+Shift+D" @click="take()">
            <Icon name="keyboard" />{{ t('sessions.control.take') }}
          </button>
          <button v-if="personDelegated" type="button" class="btn btn-sm btn-primary" data-testid="person-take-back" @click="takeBack()"><Icon name="arrowLeft" />{{ t('person.takeBack') }}</button>
        </span>
      </template>
      <template v-else>
        <Icon name="globe" />
        <span class="term-bar-text">{{ t('web.view.opening', { name: tab.name }) }}</span>
      </template>
    </div>

    <HandoverQuestion v-if="personAsked && !ended" :key="`${personAsked.core}:${personAsked.id}`" :q="personAsked" place="tab" />
    <!-- The agent's request that the user does in the page: its words, and Refuse. Giving control back answers it. -->
    <div v-if="asked && !ended" class="web-strip" data-tone="info" role="status" data-testid="web-asked">
      <Icon name="message" />
      <span class="web-strip-text">
        <span class="web-strip-label">{{ t('web.ask.inPage') }}</span>
        <q class="web-quote" data-testid="web-asked-message">{{ asked.message }}</q>
      </span>
      <button type="button" class="btn btn-sm web-strip-end" data-testid="web-asked-decline" @click="decline()"><Icon name="x" />{{ t('web.ask.decline') }}</button>
    </div>

    <!-- The address line: Back and the address. -->
    <form v-if="!ended && !away" class="web-nav" data-testid="web-nav" @submit.prevent="go()">
      <button
        type="button"
        class="btn btn-sm btn-icon btn-quiet"
        data-testid="web-back"
        :aria-disabled="control !== 'user'"
        :aria-label="t('web.nav.back')"
        v-tip="control === 'user' ? t('web.nav.back') : t('web.nav.backAgent')"
        @click="back()"
      ><Icon name="arrowLeft" /></button>
      <label :for="`web-address-${tab.key}`" class="visually-hidden">{{ t('web.nav.address') }}</label>
      <input
        :id="`web-address-${tab.key}`"
        ref="address"
        v-model="typed"
        class="input web-address"
        :class="{ 'web-address-live': control === 'user' }"
        type="text"
        inputmode="url"
        autocomplete="off"
        autocapitalize="none"
        spellcheck="false"
        :readonly="control !== 'user'"
        :aria-describedby="[control !== 'user' && `web-address-hint-${tab.key}`, through && `web-through-${tab.key}`].filter(Boolean).join(' ') || undefined"
        data-testid="web-address"
        :data-editable="control === 'user'"
        @input="editing = true"
        @keydown.escape.prevent.stop="resetAddress()"
      />
      <span :id="`web-address-hint-${tab.key}`" class="visually-hidden">{{ t('web.nav.readonly') }}</span>
      <span v-if="through" v-tip="throughText" class="web-through" data-testid="web-through" :data-kind="through.kind">
        <Icon name="tunnel" /><span aria-hidden="true">{{ t(`web.way.short.${through.kind}`) }}</span><span :id="`web-through-${tab.key}`" class="visually-hidden">{{ throughText }}</span>
      </span>
      <button v-if="control === 'user'" type="submit" class="btn btn-sm" data-testid="web-go"><Icon name="arrowRight" />{{ t('web.nav.go') }}</button>
    </form>

    <!-- The page's tabs: when there are several, or the user may open one. -->
    <div v-if="showTabs" ref="tabsBar" class="web-tabs" role="toolbar" :aria-label="t('web.tabs.label')" data-testid="web-tabs">
      <span v-for="x in tabs" :key="x.tab" class="web-tab" :data-current="x.current" data-testid="web-tab" :data-tab="x.tab">
        <button
          type="button"
          class="btn btn-sm btn-quiet web-tab-select"
          :aria-current="x.current ? 'true' : undefined"
          :aria-disabled="control !== 'user'"
          :title="x.url"
          data-testid="web-tab-select"
          @click="!x.current && selectTab(x.tab)"
        ><span class="web-tab-title">{{ tabTitle(x) }}</span></button>
        <button
          v-if="control === 'user' && tabs.length > 1"
          type="button"
          class="btn btn-sm btn-icon btn-quiet web-tab-close"
          :aria-label="t('web.tabs.close', { title: tabTitle(x) })"
          data-testid="web-tab-close"
          @click="closePageTab(x.tab)"
        ><Icon name="x" /></button>
      </span>
      <button v-if="control === 'user'" type="button" class="btn btn-sm btn-quiet" data-testid="web-tab-new" @click="newPageTab()"><Icon name="plus" />{{ t('web.tabs.new') }}</button>
    </div>

    <p v-if="problemText" class="term-status" data-tone="danger" role="alert" data-testid="desktop-problem"><Icon name="alert" /><span>{{ problemText }}</span></p>

    <!-- The page's script dialog: not in the picture, so it is shown and answered here. -->
    <div v-if="dialog" v-card class="web-strip web-dialog" data-tone="warning" data-testid="web-dialog" :data-kind="dialog.kind" role="group" :aria-labelledby="`web-dialog-title-${tab.key}`">
      <Icon name="message" />
      <div class="web-strip-text">
        <span :id="`web-dialog-title-${tab.key}`" class="web-strip-label">{{ te(`web.dialog.kind.${dialog.kind}`) ? t(`web.dialog.kind.${dialog.kind}`) : t('web.dialog.kind.other') }}</span>
        <span v-if="dialogFrom" class="web-dialog-from" data-testid="web-dialog-from" :data-which="dialogFrom.which" :data-tone="dialogFrom.which === 'shown' ? undefined : 'warning'"><PlainText :text="t(`web.dialog.from.${dialogFrom.which}`, { site: dialogFrom.site })" /></span>
        <q v-if="dialog.message" class="web-quote" data-testid="web-dialog-message"><PlainText :text="dialog.message" lines /></q>
        <span v-if="control !== 'user'" class="muted web-strip-hint">{{ t('web.dialog.agent', { take: keysOf('desktopControl') }) }}</span>
      </div>
      <form v-if="control === 'user'" class="web-strip-end web-dialog-form" @submit.prevent="answerDialog(true)">
        <template v-if="dialog.kind === 'prompt'">
          <label :for="`web-dialog-text-${tab.key}`" class="visually-hidden">{{ t('web.dialog.answer') }}</label>
          <input :id="`web-dialog-text-${tab.key}`" ref="prompt" class="input web-dialog-input" type="text" autocomplete="off" data-testid="web-dialog-text" />
        </template>
        <button v-if="dialog.kind !== 'alert'" type="button" class="btn btn-sm" data-testid="web-dialog-cancel" @click="answerDialog(false)">
          {{ dialog.kind === 'beforeunload' ? t('web.dialog.stay') : t('web.dialog.cancel') }}
        </button>
        <button type="submit" class="btn btn-sm btn-primary" data-testid="web-dialog-ok">{{ dialog.kind === 'beforeunload' ? t('web.dialog.leave') : t('web.dialog.ok') }}</button>
      </form>
    </div>

    <!-- The downloads the session keeps on the core: each one can be saved to this computer. -->
    <WebDownloads v-if="!ended && !away" :session="tab.name" :core="core" />

    <WebCertificateNotice v-if="!ended && !away" :page="page" :session="tab.name" :core="core" :control="control" :stage="stage" :again="(url) => act(() => api.webUserNavigate(tab.name, url, core))" />

    <div ref="stage" class="desktop-stage web-stage" data-testid="desktop-stage">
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
          :aria-keyshortcuts="personHeld ? undefined : 'Control+Shift+D'"
          :data-control="control"
          data-testid="desktop-canvas"
        ></canvas>
        <!-- The window's own list of the page's drop-down. A press on its edge or on the note leaves the keyboard in the list. -->
        <div v-if="select" class="web-select" :style="listStyle" @mousedown.self.prevent>
          <div
            ref="list"
            class="web-select-list"
            role="listbox"
            tabindex="-1"
            :aria-label="t('web.select.label')"
            :aria-describedby="select.more ? `web-select-more-${tab.key}` : undefined"
            :aria-activedescendant="activeIndex >= 0 ? optionId(activeIndex) : undefined"
            data-testid="web-select"
            :style="optionsHeight ? { blockSize: `${optionsHeight}px` } : undefined"
            @keydown="onListKey"
          >
            <div
              v-for="(o, i) in select.options"
              :id="optionId(i)"
              :key="o.index"
              class="web-option"
              role="option"
              :aria-selected="o.selected"
              :aria-disabled="o.disabled || undefined"
              :data-active="i === activeIndex"
              data-testid="web-option"
              :data-index="o.index"
              @pointerenter="!o.disabled && (activeIndex = i)"
              @click="choose(i)"
            >
              <Icon :name="o.selected ? 'check' : 'dot'" :class="{ 'web-option-mark': true, 'web-option-none': !o.selected }" />
              <span>{{ o.label || o.value }}</span>
            </div>
          </div>
          <!-- The core cuts a very long list: under what can be chosen, always in view. -->
          <p v-if="select.more" :id="`web-select-more-${tab.key}`" class="web-select-more" data-testid="web-select-more" @mousedown.prevent><Icon name="info" /><span>{{ t('web.select.more', { n: select.more }) }}</span></p>
        </div>
      </div>
      <LinkState v-if="!ended" variant="mark" :core="desktop.core" />
      <div v-if="state.status === 'starting'" class="desktop-overlay">
        <LoadingState :label="t('web.view.opening', { name: tab.name })" :text="t('web.view.opening', { name: tab.name })" />
      </div>
    </div>
    <p v-if="state.status === 'error' && state.error" class="term-status" data-tone="danger" role="alert">
      <Icon name="alert" /><span data-testid="desktop-error">{{ errorText(t, te, state.error) }}</span>
    </p>
    <DesktopEnd v-else-if="ended && (state.code || state.reason)" :code="state.code" :reason="state.reason" />
    <p :id="`desktop-foot-${tab.key}`" class="desktop-foot" data-testid="desktop-foot">
      <span v-if="page?.title && !ended" class="web-foot-title" data-testid="web-title">{{ page.title }}</span>
      <span v-if="state.width" data-testid="desktop-size">{{
        fit.scale < 1
          ? t('rdp.view.sizeScaled', { width: state.width, height: state.height, percent })
          : t('rdp.view.size', { width: state.width, height: state.height })
      }}</span>
      <!-- With the keyboard in the other of two tabs neither the keys nor the shortcut of the control come here. -->
      <span v-if="keyBack && control === 'user'" data-testid="desktop-keyboard-other">{{ t('split.keyboardOther', { back: keyBack }) }}</span>
      <span v-else-if="control === 'user'">{{ personHeld ? t('web.view.hintOwn', { leave: keysOf('nextRegion') }) : t('web.view.hintUser', { giveBack: keysOf('desktopControl'), leave: keysOf('nextRegion') }) }}</span>
      <span v-else-if="control === 'agent' && !keyBack">{{ t('rdp.view.hintAgent', { take: keysOf('desktopControl') }) }}</span>
      <LinkState v-if="!ended" variant="foot" :core="desktop.core" />
    </p>
  </section>
</template>
