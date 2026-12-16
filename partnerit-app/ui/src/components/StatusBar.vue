<script setup lang="ts">
// The status bar at the bottom of the workspace: a failed login renewal on the start; at the end the PartnerIT core in
// use, the synchronisation indicator (its state in words and the number of items waiting; it opens its panel) and the
// list of keyboard shortcuts. Each state is told by an icon and words; colour only repeats it. The standalone work
// mode has no synchronisation, so the indicator is not there at all.
//
// The core in use is a menu button (ui-components/menu): its name (or "local" for this computer's core, so the label
// "Core" is not repeated) and the state of its link when it is not linked. Its menu lists every core of the window,
// one of them checked (menuitemradio), each with the state of its link and, while the link is up, its single sign-on
// (server mode, once one was tried): choosing another makes it the active core while the links to the others stay
// up, so the Systems, knowledge, sessions and agents lists follow it and every tab keeps its own core. The last item
// opens the settings at the list of cores. When the link to another core was lost, the button says it too, with the
// warning icon: its tabs show old pictures and its questions do not arrive, whichever core is in use.
// The menu is a `popover="auto"` placed over its button with anchor
// positioning; without popover support this script opens, places and closes it (Escape, a click outside, Tab).
// Opening with the keyboard puts focus on the checked core; the arrows move between the items; Escape closes and
// returns focus to the button.
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow } from '../api'
import { activeCore, coreErrorText, coreLabel, coreShortName, cores, delegationOf, delegationTone, linkShort, linkTone, namedText } from '../cores'
import { has } from '../features'
import { withKeys } from '../keyboard'
import { announce, notify } from '../notify'
import { toggleSide, ui } from '../panels'
import { useRoving } from '../roving'
import { services, syncShown } from '../services'
import { app } from '../state'
import Icon, { type IconName } from './ui/Icon.vue'

const { t, te } = useI18n()
const state = computed(() => app.state!)

const status = computed(() => {
  if (state.value.work_paused) return t('login.status.paused')
  return state.value.status ? t(`login.status.${state.value.status}`) : null
})

const syncState = computed(() => services.sync?.state ?? 'stopped')
const syncWords = computed(() => t(`sync.state.${syncState.value}`))
const SYNC_ICON: Record<string, IconName> = {
  up_to_date: 'cloudCheck',
  sending: 'cloudUp',
  offline: 'cloudOff',
  halted: 'ban',
  problem: 'alert',
  stopped: 'cloud',
}
const SYNC_TONE: Record<string, string> = { up_to_date: 'success', offline: 'warning', halted: 'danger', problem: 'danger' }

// The core in use: its name, and the state of its link only when it is not linked (the usual case says nothing more).
const core = computed(() => activeCore())
const coreTone = computed(() => {
  const tone = linkTone(state.value.core)
  return tone === 'success' || tone === 'neutral' ? undefined : tone
})
const rows = computed(() => cores.view?.cores ?? [])
/** The other cores whose link was lost or cannot be made. Not those another window took over or that were stopped: a
 *  person did that on purpose. */
const DELIBERATE = ['core_link_taken_over', 'core_link_stopped']
const othersDown = computed(() => rows.value.filter((row) => !row.active && row.link?.state === 'failed' && !DELIBERATE.includes(row.link.code)))
const indicatorTip = computed(() =>
  [t('cores.indicator.tip'), ...othersDown.value.map((row) => `${coreShortName(t, row)}: ${linkShort(t, row.link)}`)].join('\n'),
)
/** A row's link in words; the active core's from the application's state, which says it first. */
const rowLink = (row: CoreRow) => (row.active ? state.value.core : row.link)
/** A core the window holds no link to is idle, not a problem: neutral, unlike a link that failed. */
const rowTone = (row: CoreRow) => (!rowLink(row) || rowLink(row)?.state === 'none' ? 'neutral' : linkTone(rowLink(row)))
const LINK_ICON: Record<string, IconName> = { success: 'check', neutral: 'refresh', warning: 'alert', danger: 'alert' }
/** A row's single sign-on, while the window's link to its core is up (a sign-on over a link that ended says nothing). */
const rowSso = (row: CoreRow) => (rowLink(row)?.state === 'linked' ? delegationOf(row.id) : null)
const SSO_ICON: Record<string, IconName> = { signing_in: 'refresh', signed_in: 'check', failed: 'alert' }

// ---- the menu

const trigger = ref<HTMLButtonElement | null>(null)
const menu = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const open = ref(false)
const native = has('popover')
const anchored = has('anchorPositioning')
const focusgroup = has('focusgroup')
let byKeyboard = false

useRoving(list, { items: '[data-menu-item]', orientation: 'vertical', focusgroup: 'menu nomemory' })

/** Without anchor positioning: over the button, its end edge on the button's end edge, kept inside the window. */
function place(): void {
  if (anchored && native) return
  const b = trigger.value?.getBoundingClientRect()
  const m = menu.value
  if (!b || !m) return
  const width = document.documentElement.clientWidth
  m.style.insetBlockEnd = `${Math.round(document.documentElement.clientHeight - b.top + 4)}px`
  m.style.insetInlineEnd = `${Math.max(4, Math.round(width - b.right))}px`
  m.style.insetInlineStart = 'auto'
  m.style.insetBlockStart = 'auto'
}

/** The keyboard goes to the checked core, else the first item. */
function focusChecked(): void {
  const items = menu.value?.querySelectorAll<HTMLElement>('[data-menu-item]')
  const checked = menu.value?.querySelector<HTMLElement>('[data-menu-item][aria-checked=true]')
  ;(checked ?? items?.[0])?.focus()
}

function onToggle(e: Event): void {
  open.value = (e as ToggleEvent).newState === 'open'
  if (open.value) {
    place()
    if (byKeyboard) focusChecked()
  }
}

function outside(e: PointerEvent): void {
  const target = e.target as Node
  if (!menu.value?.contains(target) && !trigger.value?.contains(target)) hide(false)
}

function show(keyboard: boolean): void {
  byKeyboard = keyboard
  if (native) {
    menu.value?.showPopover()
    return
  }
  open.value = true
  void nextTick(() => {
    place()
    if (keyboard) focusChecked()
  })
  document.addEventListener('pointerdown', outside, true)
}

function hide(restore: boolean): void {
  if (native) {
    if (menu.value?.matches(':popover-open')) menu.value.hidePopover()
  } else {
    open.value = false
    document.removeEventListener('pointerdown', outside, true)
  }
  if (restore) trigger.value?.focus()
}

function onTriggerClick(e: MouseEvent): void {
  if (open.value) hide(false)
  else show(e.detail === 0)
}

function onTriggerKey(e: KeyboardEvent): void {
  if ((e.key === 'ArrowUp' || e.key === 'ArrowDown') && !open.value) {
    e.preventDefault()
    show(true)
  }
}

function onMenuKey(e: KeyboardEvent): void {
  if (e.key === 'Escape') {
    e.preventDefault()
    e.stopPropagation()
    hide(true)
  } else if (e.key === 'Tab') {
    hide(false)
  }
}

/** Makes `row` the active core; the links to the others stay up. Said in words when done, shown when refused. */
async function choose(row: CoreRow): Promise<void> {
  hide(true)
  if (row.active) return
  try {
    await coresApi.activate(row.id)
    announce(namedText(t, 'cores.list.switched', row, 'name'))
  } catch (e) {
    notify({ key: 'core-switch', tone: 'danger', icon: 'alert', title: namedText(t, 'cores.menu.failed', row, 'name'), text: coreErrorText(t, te, asApiError(e)), testid: 'toast-core-switch' })
  }
}

function openCores(): void {
  // The keyboard goes back to the menu's button first: the dialog returns it there when it closes.
  hide(true)
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
}

onBeforeUnmount(() => document.removeEventListener('pointerdown', outside, true))
</script>

<template>
  <footer class="statusbar" data-region="status">
    <div class="statusbar-start">
      <p v-if="status" class="status-text" data-tone="warning" role="status">
        <Icon name="alert" /><span class="truncate" data-testid="status">{{ status }}</span>
      </p>
    </div>
    <div class="statusbar-end">
      <div v-if="core" class="core-switch">
        <button
          id="core-indicator"
          ref="trigger"
          v-tip="indicatorTip"
          type="button"
          class="btn status-item core-indicator"
          :data-tone="coreTone ?? (othersDown.length ? 'warning' : undefined)"
          aria-haspopup="menu"
          :aria-expanded="open"
          aria-controls="core-menu"
          :data-core="core.id"
          :data-state="state.core?.state"
          data-testid="core-indicator"
          @click="onTriggerClick"
          @keydown="onTriggerKey"
        >
          <Icon name="server" />
          <span class="status-label">{{ t('cores.indicator.label') }}:</span>
          <span class="truncate core-indicator-name" data-testid="core-indicator-name">{{ coreLabel(t, core) }}</span>
          <span v-if="state.core?.state !== 'linked'" data-testid="core-indicator-state"> · {{ linkShort(t, state.core) }}</span>
          <span v-if="othersDown.length" class="core-others-down" data-testid="core-others-down" :data-count="othersDown.length">
            · <Icon name="alert" />{{ othersDown.length === 1 ? t('cores.indicator.otherDown', { core: coreShortName(t, othersDown[0]) }) : t('cores.indicator.othersDown', { n: othersDown.length }) }}
          </span>
          <Icon name="chevronDown" class="core-indicator-chevron" />
        </button>
        <div
          id="core-menu"
          ref="menu"
          class="menu core-menu"
          data-testid="core-menu"
          :popover="native ? 'auto' : undefined"
          :hidden="native ? undefined : !open"
          @toggle="onToggle"
          @keydown="onMenuKey"
        >
          <div ref="list" :role="focusgroup ? undefined : 'menu'" aria-labelledby="core-indicator">
            <div role="group" :aria-label="t('cores.menu.group')">
              <button
                v-for="row in rows"
                :key="row.id"
                type="button"
                class="menu-item core-menu-item"
                data-menu-item
                role="menuitemradio"
                :aria-checked="row.active"
                data-testid="core-menu-item"
                :data-core="row.id"
                :data-tone="rowTone(row)"
                @click="choose(row)"
              >
                <Icon :name="row.active ? 'check' : 'dot'" class="core-menu-mark" />
                <span class="core-menu-text">
                  <span class="core-menu-name">{{ coreShortName(t, row) }}</span>
                  <span class="core-menu-state" data-testid="core-menu-state">
                    <Icon :name="rowTone(row) === 'neutral' && rowLink(row)?.state !== 'connecting' ? 'dot' : LINK_ICON[rowTone(row)]" />{{ linkShort(t, rowLink(row)) }}
                  </span>
                  <span v-if="rowSso(row)" class="core-menu-state core-menu-sso" :data-tone="delegationTone(rowSso(row)!)" data-testid="core-menu-sso" :data-state="rowSso(row)!.state">
                    <Icon :name="SSO_ICON[rowSso(row)!.state]" />{{ t(`cores.sso.short.${rowSso(row)!.state}`) }}
                  </span>
                </span>
              </button>
            </div>
            <hr aria-hidden="true" class="menu-rule" />
            <button
              type="button"
              class="menu-item"
              data-menu-item
              :role="focusgroup ? undefined : 'menuitem'"
              aria-haspopup="dialog"
              data-testid="core-menu-manage"
              @click="openCores"
            >
              <Icon name="sliders" />
              <span>{{ t('cores.menu.manage') }}</span>
            </button>
          </div>
        </div>
      </div>
      <button
        v-if="syncShown()"
        v-tip="withKeys(t('sync.title'), 'sync')"
        type="button"
        class="btn status-item"
        :data-tone="SYNC_TONE[syncState]"
        :aria-expanded="services.syncOpen"
        aria-controls="sync-panel"
        aria-keyshortcuts="Control+Shift+Y"
        :data-state="services.sync?.state ?? 'stopped'"
        :data-pending="services.sync?.pending ?? 0"
        data-testid="sync-entry"
        @click="toggleSide('sync')"
      >
        <Icon :name="SYNC_ICON[syncState]" />
        <span class="status-label">{{ t('sync.entry') }}:</span>
        <span data-testid="sync-state">{{ syncWords }}</span>
        <span v-if="services.sync?.pending" class="muted" data-testid="sync-waiting"> · {{ t('sync.waiting', { n: services.sync.pending }) }}</span>
      </button>
      <button
        v-tip="withKeys(t('keys.title'), 'shortcuts')"
        type="button"
        class="btn status-item"
        data-testid="shortcuts-entry"
        aria-haspopup="dialog"
        aria-keyshortcuts="Control+Shift+?"
        @click="ui.shortcutsOpen = true"
      >
        <Icon name="keyboard" />
        <span class="status-label">{{ t('keys.entry') }}</span>
      </button>
    </div>
  </footer>
</template>
