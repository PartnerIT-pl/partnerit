<script setup lang="ts">
// The status bar at the bottom of the workspace: a failed login renewal on the start; at the end the PartnerIT core in
// use (its name, or "local" for this computer's core, whose name is the word "Core" and repeated the label; it opens
// the settings at the list of cores), the synchronisation
// indicator (its state in words and the number of items waiting; it opens its panel) and the list of keyboard
// shortcuts. Each state is told by an icon and words; colour only repeats it. The standalone work mode has no
// synchronisation, so the indicator is not there at all.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { activeCore, coreLabel, linkShort, linkTone } from '../cores'
import { withKeys } from '../keyboard'
import { toggleSide, ui } from '../panels'
import { services, syncShown } from '../services'
import { app } from '../state'
import Icon, { type IconName } from './ui/Icon.vue'

const { t } = useI18n()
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

function openCores(): void {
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
      <button
        v-if="core"
        v-tip="t('cores.indicator.tip')"
        type="button"
        class="btn status-item core-indicator"
        :data-tone="coreTone"
        aria-haspopup="dialog"
        :data-core="core.id"
        :data-state="state.core?.state"
        data-testid="core-indicator"
        @click="openCores"
      >
        <Icon name="server" />
        <span class="status-label">{{ t('cores.indicator.label') }}:</span>
        <span class="truncate core-indicator-name" data-testid="core-indicator-name">{{ core.transport === 'local' ? t('cores.indicator.local') : coreLabel(t, core) }}</span>
        <span v-if="state.core?.state !== 'linked'" data-testid="core-indicator-state"> · {{ linkShort(t, state.core) }}</span>
      </button>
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
        <span class="muted" data-testid="sync-waiting"> · {{ t('sync.waiting', { n: services.sync?.pending ?? 0 }) }}</span>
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
