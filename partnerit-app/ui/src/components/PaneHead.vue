<script setup lang="ts">
// The line over each of two tabs shown together: which one it is, whether the keyboard is in it, and the way to have it
// alone. A tab shown alone has none: the strip names it.
//
// What is typed goes to a server, so the pane that has the keyboard says so in words, beside a frame in the focus
// colour (views.css, by `:focus-within`, so it can never say more than is true). The words are for the eye: assistive
// technology knows where the focus is.
import { useI18n } from 'vue-i18n'
import { tabCli, tabDetail, tabIcon, tabTitle } from '../tab-name'
import { leaveSplit, type StripTab } from '../workspace'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'

/** `tip`: the tab's tooltip, which has the real host or folder; `core`: the tab's core, when tabs name theirs. */
defineProps<{ tab: StripTab; tip: string; core?: string | null }>()
const { t } = useI18n()
</script>

<template>
  <div class="pane-head" :data-testid="`pane-head-${tab.key}`">
    <CliMark v-if="tabCli(tab)" :cli="tabCli(tab)!" />
    <Icon v-else :name="tabIcon(tab)" />
    <span class="pane-name" :title="tip">
      <span class="pane-title" data-testid="pane-title">{{ tabTitle(t, tab) }}</span>
      <span v-if="tabDetail(t, tab)" class="pane-real" data-testid="pane-real">{{ tabDetail(t, tab) }}</span>
      <span v-if="core" class="pane-real">{{ core }}</span>
    </span>
    <span class="pane-keyboard" aria-hidden="true" data-testid="pane-keyboard"><Icon name="keyboard" /><span>{{ t('split.keyboard') }}</span></span>
    <button
      v-tip="t('split.leaveNamed', { name: tabTitle(t, tab) })"
      type="button"
      class="btn btn-quiet btn-sm btn-icon"
      :aria-label="t('split.leaveNamed', { name: tabTitle(t, tab) })"
      data-testid="pane-alone"
      @mousedown.stop
      @click="leaveSplit(tab.key)"
    >
      <Icon name="single" />
    </button>
  </div>
</template>
