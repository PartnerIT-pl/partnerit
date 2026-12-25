<script setup lang="ts">
// "Check for updates" (job-3kbw; owner's decision, 2026-12-25: PartnerIT makes no connection of its own accord). The
// status bar has it beside the version; a core too old for a feature and the screen of a failed link have it where the
// newest version is needed and not known. The tip says what the press does: whom it asks, and what that sends.
// While the window asks, the button stays (it keeps the keyboard), says so and does nothing.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { checkForUpdates, updates } from '../update-state'
import Icon from './ui/Icon.vue'

const { t } = useI18n()
const asking = computed(() => updates.status?.check === 'checking')
</script>

<template>
  <button v-tip="t('updates.check.tip')" type="button" class="btn update-check" :aria-disabled="asking" data-testid="update-check" :data-state="updates.status?.check" @click="checkForUpdates">
    <Icon name="refresh" /><span class="status-label">{{ t(asking ? 'updates.check.asking' : 'updates.check.button') }}</span>
  </button>
</template>
