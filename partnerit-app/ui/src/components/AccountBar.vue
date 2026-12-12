<script setup lang="ts">
// The account menu at the end of the top bar (ui-components/menu): the account's display name (its id when it has
// none; a long name wraps in the menu head and the hint, components.css), roles and the PartnerIT core it is signed in on
// (and the core it was signed in through, after a single sign-on), the keyboard
// shortcuts, the settings and "Log out". In the standalone work mode there is no account: the same place says that
// the application works standalone, and its menu has the shortcuts and the settings but no "Log out". The menu is a
// `popover="auto"` placed under its button with anchor positioning; without popover support it is a plain hidden element that this script opens, places and closes (Escape, a click outside,
// Tab). Opening with the keyboard puts focus on the first item; the arrows move between the items; Escape closes and
// returns focus to the button. Its content stays in the DOM while it is closed.
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { activeCore, coreLabel, coreLogin, cores, throughLabel } from '../cores'
import { has } from '../features'
import { keysOf } from '../keyboard'
import { ui } from '../panels'
import { useRoving } from '../roving'
import { app, isStandalone } from '../state'
import Icon from './ui/Icon.vue'

const { t, te } = useI18n()
const state = computed(() => app.state!)
const standalone = computed(() => isStandalone())
// The roles under a label ("Roles: administrator, operator"): the Polish role names are spelt as the English ones, and
// a bare list read as untranslated (job-4lj.88).
const roles = computed(() => {
  const names = (state.value.account?.roles ?? []).map((r) => (te(`role.${r}`) ? t(`role.${r}`) : r))
  if (names.length === 0) return ''
  return t(names.length === 1 ? 'account.role' : 'account.roles', { roles: names.join(', ') })
})
// Where the account is signed in: through which core, after a single sign-on; else the core in use, when there are
// several or it is not this computer's.
const coreLine = computed(() => {
  const row = activeCore()
  if (!row) return null
  const through = throughLabel(t, coreLogin(row))
  if (through) return t('account.through', { core: coreLabel(t, row), through })
  if (row.transport !== 'local' || (cores.view?.cores.length ?? 0) > 1) return t('account.onCore', { core: coreLabel(t, row) })
  return null
})
const trigger = ref<HTMLButtonElement | null>(null)
const menu = ref<HTMLElement | null>(null)
const list = ref<HTMLElement | null>(null)
const open = ref(false)
const native = has('popover')
const anchored = has('anchorPositioning')
let byKeyboard = false

useRoving(list, { items: '[data-menu-item]', orientation: 'vertical', focusgroup: 'menu nomemory' })

function place(): void {
  if (anchored && native) return
  const b = trigger.value?.getBoundingClientRect()
  const m = menu.value
  if (!b || !m) return
  m.style.insetBlockStart = `${Math.round(b.bottom + 4)}px`
  m.style.insetInlineEnd = `${Math.max(4, Math.round(document.documentElement.clientWidth - b.right))}px`
  m.style.insetInlineStart = 'auto'
  m.style.insetBlockEnd = 'auto'
}

function focusFirst(): void {
  menu.value?.querySelector<HTMLElement>('[data-menu-item]')?.focus()
}

function onToggle(e: Event): void {
  open.value = (e as ToggleEvent).newState === 'open'
  if (open.value) {
    place()
    if (byKeyboard) focusFirst()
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
    if (keyboard) focusFirst()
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
  if (e.key === 'ArrowDown' && !open.value) {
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

function shortcuts(): void {
  hide(false)
  ui.shortcutsOpen = true
}

function settings(): void {
  // The keyboard goes back to the menu's button first: the dialog returns it there when it closes.
  hide(true)
  ui.settingsOpen = true
}

function logout(): void {
  hide(false)
  void api.logout().catch(() => {})
}

onBeforeUnmount(() => document.removeEventListener('pointerdown', outside, true))
</script>

<template>
  <div v-if="state.account || !state.dev_no_login" class="account" data-region="account">
    <button
      id="account-trigger"
      ref="trigger"
      v-tip="standalone ? t('account.standaloneTip') : state.account ? t('account.signedIn', { id: state.account.name || state.account.id }) : t('account.menu')"
      type="button"
      class="btn tool account-trigger"
      aria-haspopup="menu"
      :aria-expanded="open"
      aria-controls="account-menu"
      @click="onTriggerClick"
      @keydown="onTriggerKey"
    >
      <template v-if="standalone">
        <Icon name="monitor" />
        <span class="tool-label" data-testid="standalone-label">{{ t('account.standalone') }}</span>
      </template>
      <template v-else>
        <Icon name="user" />
        <span class="visually-hidden">{{ t('account.menu') }}</span>
      </template>
      <Icon name="chevronDown" />
    </button>
    <div
      id="account-menu"
      ref="menu"
      class="menu"
      :popover="native ? 'auto' : undefined"
      :hidden="native ? undefined : !open"
      @toggle="onToggle"
      @keydown="onMenuKey"
    >
      <div v-if="standalone" class="menu-head" data-testid="standalone-note">
        <span>{{ t('account.standaloneTitle') }}</span>
        <span class="muted">{{ t('account.standaloneNote') }}</span>
      </div>
      <div v-else-if="state.account" class="menu-head" data-testid="account">
        <span>{{ t('account.signedIn', { id: state.account.name || state.account.id }) }}</span>
        <span class="muted" data-testid="account-roles">{{ roles }}</span>
        <span v-if="coreLine" class="muted" data-testid="account-core">{{ coreLine }}</span>
      </div>
      <div
        ref="list"
        :role="has('focusgroup') ? undefined : 'menu'"
        aria-labelledby="account-trigger"
      >
        <button
          type="button"
          class="menu-item"
          data-menu-item
          :role="has('focusgroup') ? undefined : 'menuitem'"
          @click="shortcuts"
        >
          <Icon name="keyboard" />
          <span>{{ t('keys.title') }}</span>
          <span class="menu-keys" aria-hidden="true">{{ keysOf('shortcuts') }}</span>
        </button>
        <button
          type="button"
          class="menu-item"
          data-menu-item
          data-testid="settings-entry"
          aria-haspopup="dialog"
          :role="has('focusgroup') ? undefined : 'menuitem'"
          @click="settings"
        >
          <Icon name="sliders" />
          <span>{{ t('settings.entry') }}</span>
        </button>
        <button
          v-if="!state.dev_no_login && !standalone"
          type="button"
          class="menu-item"
          data-menu-item
          data-testid="logout-button"
          :role="has('focusgroup') ? undefined : 'menuitem'"
          @click="logout"
        >
          <Icon name="logOut" />
          <span>{{ t('login.logout') }}</span>
        </button>
      </div>
    </div>
  </div>
</template>
