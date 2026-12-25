<script setup lang="ts">
// "Check for updates" (job-3kbw; owner's decision, 2026-12-25: PartnerIT makes no connection of its own accord). The
// status bar has it beside the version; a core too old for a feature and the screen of a failed link have it where the
// newest version is needed and not known. The tip says what the press does: whom it asks, and what that sends.
// While the window asks, the button stays (it keeps the keyboard), says so and does nothing. The clock says it where the words
// have no room (a compact window), without motion. The tip starts with what the last check found; where the status
// bar has no room for the version and those words, the icon tells it too (updates.css).
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { checkForUpdates, updates } from '../update-state'
import { checkedText } from '../updates'
import Icon, { type IconName } from './ui/Icon.vue'

const { t } = useI18n()
const asking = computed(() => updates.status?.check === 'checking')
const found = computed(() => (updates.status ? checkedText(t, updates.status) : ''))
const foundIcon = computed<IconName>(() => (updates.status?.check === 'failed' ? 'cloudOff' : updates.status?.window.freshness === 'newer' ? 'info' : 'check'))
const tip = computed(() => (asking.value ? t('updates.check.asking') : [found.value, t('updates.check.tip')].filter(Boolean).join('\n')))
</script>

<template>
  <button v-tip="tip" type="button" class="btn update-check" :aria-disabled="asking" data-testid="update-check" :data-state="updates.status?.check" @click="checkForUpdates">
    <Icon :name="asking ? 'clock' : 'refresh'" class="update-check-icon" /><Icon v-if="found" :name="foundIcon" class="update-check-found" /><span class="status-label">{{ t(asking ? 'updates.check.asking' : 'updates.check.button') }}</span>
  </button>
</template>
