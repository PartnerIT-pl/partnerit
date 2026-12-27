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
//
// Versions (job-q59c; the state is update-state.ts', the dialogs UpdateDialogs.vue's). The window's version stands at the
// start of the bar, which is otherwise empty: quiet text, with what the last check found in words. Beside it "Check for
// updates" (UpdateCheckButton.vue): the window asks GitHub only when the person presses it (job-3kbw), and it can be
// pressed again. It gives way to what there is to do instead: a button in
// the accent colour, "Update to <version>", when a newer release exists, or "Restart to use <version>" when another version
// is installed already than the one that runs (job-ks9z; an upgrade from outside the window, first: an update needs it); and, while an update runs, a button with its
// progress that opens it again. In a compact window the words give way first and the button keeps its arrow and the new
// version. The selected core's version is in its button's tooltip: a linked core is compatible with the window, and
// its version is mostly the window's, so repeating it on the bar would say little. When the core needs an update of its
// own (an older release, or a version not compatible with the window, so it does not link), its button shows an arrow, and its menu has
// "Update the core to <version>…" above "Manage cores". A local core that the window's update covers says so in the
// tooltip and has no item of its own. Beside the version, "What's new?" opens the notes of its release (job-96h4).
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import PopoverPanel from './ui/PopoverPanel.vue'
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
import UpdateCheckButton from './UpdateCheckButton.vue'
import { focusHeir } from '../focus-heir'
import { checkForUpdates, coreState, offerOf, openCoreUpdate, openWindowUpdate, refreshCore, restartVersion, running, updates, windowState } from '../update-state'
import { checkedText, checkOffered, type Badge } from '../updates'

const { t, te } = useI18n()
const state = computed(() => app.state!)

const status = computed(() => {
  const code = state.value.work_paused ? 'paused' : state.value.status
  if (!code) return null
  const whole = t(`login.status.${code}`)
  const words = (key: string, otherwise: string) => (te(key) ? t(key) : otherwise)
  return { whole, line: words(`login.statusLine.${code}`, whole), short: words(`login.statusShort.${code}`, whole) }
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
  [t('cores.indicator.tip'), coreVersionTip.value, ...othersDown.value.map((row) => `${coreShortName(t, row)}: ${linkShort(t, row.link)}`)].filter(Boolean).join('\n'),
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

// ---- versions

const win = computed(() => windowState())
const winVersion = computed(() => updates.status?.window.version ?? '')
const latest = computed(() => updates.status?.latest ?? '')
const busy = computed(() => running())
/** The version that is installed already and waits for a restart. */
const installed = computed(() => restartVersion())
const winButton = computed<'running' | 'restarting' | 'restart' | 'outdated' | null>(() => {
  if (busy.value) return updates.restarting ? 'restarting' : 'running'
  if (installed.value) return 'restart'
  return win.value === 'outdated' ? 'outdated' : null
})
const winLong = computed(() => {
  switch (winButton.value) {
    case 'restarting':
      return t('updates.bar.restarting')
    case 'restart':
      return t('updates.bar.restart', { version: installed.value })
    case 'running':
      return t('updates.bar.running', { to: latest.value }) + (percent.value === null ? '' : ` · ${percent.value} %`)
    default:
      return t('updates.bar.update', { latest: latest.value })
  }
})
/** A compact bar: the share downloaded, the word of the restart, or the new version. */
const winShort = computed(() => {
  if (winButton.value === 'restarting') return t('updates.bar.restarting')
  if (winButton.value === 'restart') return t('updates.bar.restartShort')
  return winButton.value === 'running' && percent.value !== null ? `${percent.value} %` : latest.value
})
const WIN_ICON: Record<Badge, IconName> = { checking: 'circle', current: 'check', outdated: 'arrowUp', newer: 'info', unknown: 'circle', mismatch: 'alert', behind: 'arrowUp' }
const winIcon = computed<IconName>(() => (updates.status?.check === 'failed' ? 'cloudOff' : WIN_ICON[win.value ?? 'unknown']))
/** What the last check found, in words; nothing before the first one and while the window asks (the button says that). */
const winWords = computed(() => {
  const s = updates.status
  if (!s || !win.value) return ''
  if (s.check === 'not_asked' || s.check === 'checking') return ''
  if (s.check === 'off') return t('updates.bar.off')
  if (s.check === 'failed') return t(s.problem === 'not_reached' ? 'updates.bar.unknown' : 'updates.bar.refused')
  return t(`updates.bar.${win.value}`, { latest: latest.value })
})
const winTip = computed(() => {
  const s = updates.status
  if (!s || !win.value) return ''
  if (winButton.value === 'restarting') return t('updates.bar.restartingTip')
  if (winButton.value === 'restart') return t('updates.bar.restartTip', { version: installed.value, running: winVersion.value })
  if (busy.value) return t('updates.bar.runningTip', { to: latest.value })
  if (win.value === 'outdated') return [t('updates.bar.outdatedTip', { version: winVersion.value, latest: latest.value }), s.check === 'failed' ? checkedText(t, s) : ''].filter(Boolean).join('\n')
  if (s.check === 'off') return t('updates.bar.offTip')
  if (s.check === 'failed') return [checkedText(t, s), s.problem === 'not_reached' ? t('updates.bar.unknownTip') : ''].filter(Boolean).join(' ')
  if (win.value === 'newer') return t('updates.check.newer', { version: winVersion.value, latest: latest.value })
  return winWords.value
})
/** "Check for updates" and "Update to …" replace each other: the keyboard goes with them. */
const start = ref<HTMLElement | null>(null)
focusHeir(start, () => [winButton.value, win.value], 'button.update-indicator, .update-check')
/** The share downloaded, while the window downloads and knows the size. */
const percent = computed(() => {
  const p = updates.progress
  return p?.phase === 'downloading' && p.total && typeof p.bytes === 'number' ? Math.min(100, Math.round((p.bytes / p.total) * 100)) : null
})

// The selected core: its status is asked when it changes, when its link changes and when a check answers.
watch(
  () => [core.value?.id, state.value.core?.state, updates.status?.check, updates.status?.latest] as const,
  ([id]) => {
    if (id && updates.status) void refreshCore(id)
  },
  { immediate: true },
)
const corePart = computed(() => (core.value ? updates.cores[core.value.id] : undefined))
const coreVersionState = computed(() => coreState(core.value?.id))
const coreNeeds = computed(() => offerOf(core.value?.id))
/** The linked core's own version, as its welcome said it: first, and known before (and without) a check for updates. */
const linkVersion = computed(() => (state.value.core?.state === 'linked' ? state.value.core.version : undefined))
const coreVersionTip = computed(() => {
  const part = corePart.value
  const st = coreVersionState.value
  const version = linkVersion.value ?? part?.version
  if (!st) return version ? t('updates.core.unknown', { version }) : ''
  if (!version) return st === 'checking' ? t('updates.core.checking') : t('updates.core.noVersion')
  const n = { version, latest: latest.value, window: winVersion.value, target: part?.target ?? latest.value }
  if (st === 'outdated' && part?.method === 'with_window') return t('updates.core.withWindow', n)
  // A core newer than the window's protocol: the window's update is the fix (job-q38c).
  if (st === 'mismatch' && part?.update === 'window') return t('updates.core.mismatchWindow', n)
  if (st === 'behind' && coreNeeds.value !== 'update') return t(coreNeeds.value ? 'updates.core.behindCheck' : 'updates.core.unknown', n)
  return t(`updates.core.${st}`, n)
})
const coreUpdateLabel = computed(() => {
  const part = corePart.value
  // The core needs an update that waits for the newest release: asked for here, by the same press as in the bar.
  if (coreNeeds.value === 'check') return t('updates.check.button')
  if (part?.method === 'manual') return t('updates.core.releasePage')
  return t('updates.core.update', { target: part?.target ?? latest.value })
})

function updateCore(): void {
  menu.value?.close()
  if (coreNeeds.value === 'check') void checkForUpdates()
  else if (corePart.value) openCoreUpdate(corePart.value)
}

// What's new: the release notes of the window's version, from GitHub. Quiet, as the version beside it; in a compact
// window its icon stays and its words go to the tooltip and to assistive technology.
const whatsNewTip = computed(() => (winVersion.value ? t('whatsNew.entryTip', { version: winVersion.value }) : t('whatsNew.entryTipNoVersion')))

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
    <div ref="start" class="statusbar-start">
      <!-- What is wrong with the login: a line cut to the room of the bar, or two words in a small window; the button opens
           the whole message, with what to do about it. -->
      <template v-if="status">
        <p class="visually-hidden" role="status">{{ status.whole }}</p>
        <PopoverPanel id="status-message" class="status-problem" button-class="btn status-item" button-testid="status-open">
          <template #button>
            <Icon name="alert" /><span class="truncate status-line" data-testid="status">{{ status.line }}</span><span class="status-short" aria-hidden="true">{{ status.short }}</span>
          </template>
          <p>{{ status.whole }}</p>
        </PopoverPanel>
      </template>
      <!-- The window's version: a button while there is something to do (an update, or one that runs), text otherwise. -->
      <button
        v-if="winButton"
        v-tip="winTip"
        type="button"
        class="btn status-item update-indicator"
        data-tone="accent"
        data-testid="update-window"
        :data-state="winButton"
        :data-version="winVersion"
        :data-latest="latest"
        aria-haspopup="dialog"
        @click="openWindowUpdate"
      >
        <Icon :name="winButton === 'outdated' ? 'arrowUp' : 'refresh'" />
        <span class="update-long">{{ winLong }}</span>
        <span class="update-short" aria-hidden="true">{{ winShort }}</span>
      </button>
      <p v-else-if="win" v-tip="winTip" class="status-text update-indicator" data-testid="update-window" :data-state="win" :data-version="winVersion" :data-latest="latest || undefined">
        <Icon :name="winIcon" />
        <span class="update-text">
          <span class="update-name">{{ `${t('updates.bar.name')} ` }}</span><span data-testid="update-window-version">{{ winVersion }}</span>
          <span v-if="winWords" class="update-words" data-testid="update-window-words"> · {{ winWords }}</span>
        </span>
      </p>
      <UpdateCheckButton v-if="checkOffered(updates.status) && !winButton" class="status-item" />
      <!-- The notes of this version's release (WhatsNewDialog.vue). -->
      <button
        v-tip="whatsNewTip"
        type="button"
        class="btn status-item whats-new-entry"
        data-testid="whats-new-entry"
        aria-haspopup="dialog"
        @click="ui.whatsNewOpen = true"
      >
        <Icon name="gift" />
        <span class="status-label">{{ t('whatsNew.entry') }}</span>
      </button>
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
        :button-attrs="{ 'data-tone': coreTone ?? (othersDown.length ? 'warning' : undefined), 'data-core': core.id, 'data-state': state.core?.state, 'data-version-state': coreVersionState ?? undefined }"
        menu-id="core-menu"
        menu-class="core-menu"
        menu-testid="core-menu"
      >
        <template #button>
          <Icon name="server" />
          <span class="status-label">{{ t('cores.indicator.label') }}:</span>
          <span class="truncate core-indicator-name" data-testid="core-indicator-name">{{ coreLabel(t, core) }}</span>
          <span v-if="state.core?.state !== 'linked'" data-testid="core-indicator-state"> · {{ linkShort(t, state.core) }}</span>
          <span v-else-if="state.core.other_build" data-testid="core-indicator-build"> · {{ t('cores.indicator.otherBuild') }}</span>
          <span v-if="coreNeeds" class="core-indicator-update" data-testid="update-core" :data-state="coreVersionState">
            <Icon name="arrowUp" /><span class="visually-hidden">{{ coreVersionTip }}</span>
          </span>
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
          v-if="coreNeeds"
          type="button"
          class="menu-item"
          data-menu-item
          role="menuitem"
          :aria-haspopup="coreNeeds === 'check' || corePart?.method === 'manual' ? undefined : 'dialog'"
          data-testid="core-menu-update"
          :data-offer="coreNeeds"
          :data-method="corePart?.method"
          @click="updateCore"
        >
          <Icon :name="coreNeeds === 'check' ? 'refresh' : corePart?.method === 'manual' ? 'globe' : 'arrowUp'" />
          <span>{{ coreUpdateLabel }}</span>
        </button>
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
