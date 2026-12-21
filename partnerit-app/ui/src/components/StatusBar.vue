<script setup lang="ts">
// The status bar at the bottom of the workspace: a failed login renewal on the start; at the end the PartnerIT core in
// use, the synchronisation indicator (its state in words and the number of items waiting; it opens its panel), the work
// mode and the list of keyboard shortcuts. Each state is told by an icon and words; colour only repeats it. The standalone
// work mode has no synchronisation, so the indicator is not there at all.
//
// The work mode (job-9etl; before, it was the label of the account's button in the top bar): "Standalone", or "Server"
// with the signed-in account's name, cut when long; the tooltip has the whole name, the roles and the core. It opens the
// settings, whose first setting is the work mode.
//
// The core in use is a menu button (ui-components/menu): its name (or "local" for this computer's core, so the label
// "Core" is not repeated) and the state of its link when it is not linked. Its menu lists every core of the window,
// one of them checked (menuitemradio), each with the state of its link and, while the link is up, its single sign-on
// (server mode, once one was tried): choosing another makes it the active core while the links to the others stay
// up, so the Systems, knowledge, sessions and agents lists follow it and every tab keeps its own core. The last item
// opens the settings at the list of cores. When the link to another core was lost, the button says it too, with the
// warning icon: its tabs show old pictures and its questions do not arrive, whichever core is in use.
// The menu opens over the bar; the menu itself and its keyboard are MenuButton.vue's.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type CoreRow } from '../api'
import { activeCore, coreErrorText, coreLabel, coreShortName, cores, delegationOf, delegationTone, linkShort, linkTone, namedText } from '../cores'
import { withKeys } from '../keyboard'
import { announce, notify } from '../notify'
import { toggleSide, ui } from '../panels'
import { services, syncShown } from '../services'
import { accountCore, accountName, accountRoles } from '../account-text'
import { app } from '../state'
import Icon, { type IconName } from './ui/Icon.vue'
import MenuButton from './ui/MenuButton.vue'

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

const menu = ref<InstanceType<typeof MenuButton> | null>(null)

/** Makes `row` the active core; the links to the others stay up. Said in words when done, shown when refused. */
async function choose(row: CoreRow): Promise<void> {
  menu.value?.close()
  if (row.active) return
  try {
    await coresApi.activate(row.id)
    announce(namedText(t, 'cores.list.switched', row, 'name'))
  } catch (e) {
    notify({ key: 'core-switch', tone: 'danger', icon: 'alert', title: namedText(t, 'cores.menu.failed', row, 'name'), text: coreErrorText(t, te, asApiError(e)), testid: 'toast-core-switch' })
  }
}

// ---- the work mode

// The mode itself, also in the developers' mode without a login (where isStandalone() says no).
const standalone = computed(() => state.value.work_mode.value === 'standalone')
const modeTip = computed(() => {
  const lines = [t('mode.indicator.tip', { mode: t(`mode.name.${standalone.value ? 'standalone' : 'server'}`) })]
  if (standalone.value) lines.push(t('account.standaloneNote'))
  else if (state.value.account) lines.push(t('account.signedIn', { id: accountName() }), accountRoles(t, te), accountCore(t) ?? '')
  lines.push(t('mode.indicator.open'))
  return lines.filter(Boolean).join('\n')
})

function openSettings(): void {
  ui.settingsSection = null
  ui.settingsOpen = true
}

function openCores(): void {
  // The keyboard goes back to the menu's button first: the dialog returns it there when it closes.
  menu.value?.close()
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
}
</script>

<template>
  <footer class="statusbar" data-region="status">
    <div class="statusbar-start">
      <p v-if="status" class="status-text" data-tone="warning" role="status">
        <Icon name="alert" /><span class="truncate" data-testid="status">{{ status }}</span>
      </p>
    </div>
    <div class="statusbar-end">
      <MenuButton
        v-if="core"
        ref="menu"
        class="core-switch"
        above
        :tip="indicatorTip"
        button-id="core-indicator"
        button-class="btn status-item core-indicator"
        button-testid="core-indicator"
        :button-attrs="{ 'data-tone': coreTone ?? (othersDown.length ? 'warning' : undefined), 'data-core': core.id, 'data-state': state.core?.state }"
        menu-id="core-menu"
        menu-class="core-menu"
        menu-testid="core-menu"
      >
        <template #button>
          <Icon name="server" />
          <span class="status-label">{{ t('cores.indicator.label') }}:</span>
          <span class="truncate core-indicator-name" data-testid="core-indicator-name">{{ coreLabel(t, core) }}</span>
          <span v-if="state.core?.state !== 'linked'" data-testid="core-indicator-state"> · {{ linkShort(t, state.core) }}</span>
          <span v-if="othersDown.length" class="core-others-down" data-testid="core-others-down" :data-count="othersDown.length">
            · <Icon name="alert" />{{ othersDown.length === 1 ? t('cores.indicator.otherDown', { core: coreShortName(t, othersDown[0]) }) : t('cores.indicator.othersDown', { n: othersDown.length }) }}
          </span>
          <Icon name="chevronDown" class="core-indicator-chevron" />
        </template>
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
          role="menuitem"
          aria-haspopup="dialog"
          data-testid="core-menu-manage"
          @click="openCores"
        >
          <Icon name="sliders" />
          <span>{{ t('cores.menu.manage') }}</span>
        </button>
      </MenuButton>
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
        v-tip="modeTip"
        type="button"
        class="btn status-item mode-indicator"
        data-testid="work-mode-indicator"
        :data-mode="standalone ? 'standalone' : 'server'"
        aria-haspopup="dialog"
        @click="openSettings"
      >
        <Icon :name="standalone ? 'monitor' : 'user'" />
        <span class="status-label">{{ t('mode.indicator.label') }}:</span>
        <span data-testid="work-mode-name">{{ t(standalone ? 'mode.indicator.standalone' : 'mode.indicator.server') }}</span>
        <span v-if="!standalone && state.account" class="truncate mode-account" data-testid="work-mode-account"> · {{ accountName() }}</span>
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
