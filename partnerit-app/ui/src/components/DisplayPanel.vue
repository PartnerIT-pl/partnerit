<script setup lang="ts">
// A display session in a tab of the main window (DisplayStage.vue draws it). "Open in a window" moves it to a separate
// window of its own (`display_move`): the window's place event then closes this tab (display.ts), and the choice is
// remembered for the session's programs. Closing the tab leaves the session running; the sessions panel shows it again.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApiError } from '../api'
import { coreTag } from '../cores'
import { agentTabOfDisplay, displayLabel, sizeOf } from '../display'
import { displayOf, displaySeen, displaysKnown } from '../services'
import { activate, closeTab, renewDesktop, type DesktopTab } from '../workspace'
import DisplayStage from './DisplayStage.vue'

/** `shown`: on screen, alone or beside another tab; `active`: the tab that is worked in. */
const props = defineProps<{ tab: DesktopTab; shown: boolean; active: boolean }>()
const { t } = useI18n()
const core = props.tab.desktop.core
const view = computed(() => displayOf(props.tab.name, core))
// Each linked core's list is kept: a tab tells from its own core's list that its session ended.
const known = computed(() => displaysKnown(core))
const label = computed(() => displayLabel(t, displaySeen(props.tab.name, core)))
const agentTab = computed(() => agentTabOfDisplay(view.value))
const problem = ref<ApiError | null>(null)

function toAgent(): void {
  const tab = agentTab.value
  if (!tab) return
  activate(tab.key)
  requestAnimationFrame(() => tab.session.focus())
}

async function move(): Promise<void> {
  problem.value = null
  const d = props.tab.desktop.state
  try {
    await api.displayMove(props.tab.name, 'window', sizeOf(d.width ? d : view.value), core)
  } catch (e) {
    problem.value = asApiError(e)
  }
}
</script>

<template>
  <section
    v-show="shown"
    class="term-panel desktop-panel display-panel"
    role="tabpanel"
    :aria-labelledby="`tabbtn-${tab.key}`"
    :data-testid="`panel-${tab.key}`"
    data-kind="display"
  >
    <slot />
    <DisplayStage
      :desktop="tab.desktop"
      place="tab"
      :shown="shown"
      :active="active"
      :label="label"
      :core-name="coreTag(t, core)"
      :view="view"
      :known="known"
      :id-base="`display-${tab.key}`"
      :problem="problem"
      :agent-tab="Boolean(agentTab)"
      @agent="toAgent()"
      @move="move()"
      @close="closeTab(tab.key)"
      @reopen="renewDesktop(tab)"
    />
  </section>
</template>
