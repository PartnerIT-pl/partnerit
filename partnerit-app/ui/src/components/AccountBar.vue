<script setup lang="ts">
// The account menu at the end of the top bar (ui-components/menu): the account's display name (its id when it has
// none; a long name wraps in the menu head and the hint, components.css), roles and the PartnerIT core it is signed in on
// (and the core it was signed in through, after a single sign-on), the keyboard
// shortcuts, the settings and "Log out". In the standalone work mode there is no account: the same place says that
// the application works standalone, and its menu has the shortcuts and the settings but no "Log out". The menu itself
// and its keyboard are MenuButton.vue's.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api'
import { activeCore, coreLogin, cores, namedText, throughLabel } from '../cores'
import { keysOf } from '../keyboard'
import { ui } from '../panels'
import { app, isStandalone } from '../state'
import Icon from './ui/Icon.vue'
import MenuButton from './ui/MenuButton.vue'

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
  if (through) return namedText(t, 'account.through', row, 'core', { through })
  if (row.transport !== 'local' || (cores.view?.cores.length ?? 0) > 1) return namedText(t, 'account.onCore', row)
  return null
})
const menu = ref<InstanceType<typeof MenuButton> | null>(null)
const tip = computed(() => (standalone.value ? t('account.standaloneTip') : state.value.account ? t('account.signedIn', { id: state.value.account.name || state.value.account.id }) : t('account.menu')))

// The keyboard goes back to the menu's button first: a dialog returns it there when it closes.
function shortcuts(): void {
  menu.value?.close()
  ui.shortcutsOpen = true
}

function settings(): void {
  menu.value?.close()
  ui.settingsOpen = true
}

function logout(): void {
  menu.value?.close(false)
  void api.logout().catch(() => {})
}
</script>

<template>
  <MenuButton
    v-if="state.account || !state.dev_no_login"
    ref="menu"
    class="account"
    data-region="account"
    :tip="tip"
    button-id="account-trigger"
    button-class="btn tool account-trigger"
    menu-id="account-menu"
  >
    <template #button>
      <template v-if="standalone">
        <Icon name="monitor" />
        <span class="tool-label" data-testid="standalone-label">{{ t('account.standalone') }}</span>
      </template>
      <template v-else>
        <Icon name="user" />
        <span class="visually-hidden">{{ t('account.menu') }}</span>
      </template>
      <Icon name="chevronDown" />
    </template>
    <template #head>
      <div v-if="standalone" class="menu-head" data-testid="standalone-note">
        <span>{{ t('account.standaloneTitle') }}</span>
        <span class="muted">{{ t('account.standaloneNote') }}</span>
      </div>
      <div v-else-if="state.account" class="menu-head" data-testid="account">
        <span>{{ t('account.signedIn', { id: state.account.name || state.account.id }) }}</span>
        <span class="muted" data-testid="account-roles">{{ roles }}</span>
        <span v-if="coreLine" class="muted" data-testid="account-core">{{ coreLine }}</span>
      </div>
    </template>
    <button type="button" class="menu-item" data-menu-item role="menuitem" aria-haspopup="dialog" @click="shortcuts">
      <Icon name="keyboard" />
      <span>{{ t('keys.title') }}</span>
      <span class="menu-keys" aria-hidden="true">{{ keysOf('shortcuts') }}</span>
    </button>
    <button type="button" class="menu-item" data-menu-item data-testid="settings-entry" aria-haspopup="dialog" role="menuitem" @click="settings">
      <Icon name="sliders" />
      <span>{{ t('settings.entry') }}</span>
    </button>
    <button v-if="!state.dev_no_login && !standalone" type="button" class="menu-item" data-menu-item data-testid="logout-button" role="menuitem" @click="logout">
      <Icon name="logOut" />
      <span>{{ t('login.logout') }}</span>
    </button>
  </MenuButton>
</template>
