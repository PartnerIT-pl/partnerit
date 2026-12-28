<script setup lang="ts">
// The tabs that are in windows of their own, as the main window lists them: each brings its window forward, a mark says in
// which a question waits and in which an agent works, and the last entry brings them all back. In the menu of the bar (`menu`) and on the start screen.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { PlacedTab } from '../api'
import { askingElsewhere } from '../question-owner'
import { activityAt } from '../tab-news'
import { bringAllBack, goTo, placedTitle, tabsElsewhere } from '../tab-moves'
import CliMark from './ui/CliMark.vue'
import StateIcon from './ui/StateIcon.vue'
import Icon, { type IconName } from './ui/Icon.vue'

const props = defineProps<{ menu?: boolean }>()
/** The menu closes before the other window comes forward. */
const emit = defineEmits<{ choose: [] }>()
const { t } = useI18n()
const tabs = computed(() => tabsElsewhere())
const asking = computed(() => askingElsewhere())
/** What the agent of a tab there does. Whether its answer was seen is known to its own window only. */
const doing = ({ tab }: PlacedTab) => (tab.kind === 'agent' ? activityAt(tab.terminal ?? null, tab.core).state : 'none')
const icon = ({ tab }: PlacedTab): IconName => (tab.kind === 'web' ? 'globe' : tab.kind === 'rdp' || tab.kind === 'vnc' ? 'monitor' : tab.kind === 'session_view' ? 'eye' : 'terminal')
const item = computed(() => (props.menu ? { class: 'menu-item', role: 'menuitem', 'data-menu-item': '' } : { class: 'btn start-item' }))
function run(action: () => Promise<void>): void {
  emit('choose')
  void action()
}
</script>

<template>
  <button v-for="p in tabs" :key="p.id" type="button" v-bind="item" data-testid="tab-elsewhere" :data-id="p.id" @click="run(() => goTo(p))">
    <CliMark v-if="p.tab.agent" :cli="p.tab.agent" />
    <Icon v-else :name="icon(p)" />
    <span :class="menu ? 'menu-label' : 'start-name'"><span class="visually-hidden">{{ t('tabWindow.goTo') }} </span>{{ placedTitle(p) }}</span>
    <span v-if="asking.has(p.id)" class="badge" data-tone="info" data-testid="tab-elsewhere-asks"><Icon name="message" />{{ t('prompt.tab.short') }}</span>
    <span v-else-if="doing(p) === 'needs_person'" class="badge" data-tone="info" data-mark="needs" data-testid="tab-elsewhere-needs"><Icon name="message" />{{ t('tabNews.needs') }}</span>
    <span v-else-if="doing(p) === 'working'" class="badge" data-tone="neutral" data-mark="working" data-testid="tab-elsewhere-working"><StateIcon name="working" />{{ t('tabNews.working') }}</span>
  </button>
  <hr v-if="menu" aria-hidden="true" class="menu-rule" />
  <button type="button" v-bind="menu ? item : { class: 'btn start-all' }" data-testid="tabs-bring-back" @click="run(bringAllBack)">
    <Icon name="inTab" /><span :class="{ 'menu-label': menu }">{{ t('tabWindow.bringBack') }}</span>
  </button>
</template>
