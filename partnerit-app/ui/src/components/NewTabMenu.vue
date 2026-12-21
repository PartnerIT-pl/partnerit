<script setup lang="ts">
// The "+" of the top bar (job-9etl): what opens a new tab, in a menu of its own: a new terminal on the core in use, Start
// agent and Connect, each with its shortcut. It stands in the toolbar before the switch of workspaces (or where the switch
// would begin when there are no workspaces), so it is one press away beside the Menu, and is always there. An icon that
// everybody knows from browsers and terminals, with its name for assistive technology and a tooltip that lists the
// three with their keys (ux-guide P12, P7). The menu and its keyboard are MenuButton.vue's.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { connectUi } from '../access'
import { keysOf, withKeys } from '../keyboard'
import { ui } from '../panels'
import { openTab } from '../workspace'
import Icon, { type IconName } from './ui/Icon.vue'
import MenuButton from './ui/MenuButton.vue'

const { t } = useI18n()
const menu = ref<InstanceType<typeof MenuButton> | null>(null)

interface Entry {
  /** The entry's test id. */
  id: string
  /** The id of its shortcut (keyboard.ts). */
  keys: string
  icon: IconName
  label: string
  run: () => void
}
const entries = computed<Entry[]>(() => [
  { id: 'new-terminal', keys: 'newTerminal', icon: 'terminal', label: t('terminal.new'), run: () => openTab() },
  { id: 'start-agent', keys: 'startAgent', icon: 'agent', label: t('agent.start.entry'), run: () => (ui.agentStartOpen = true) },
  { id: 'connect-entry', keys: 'connect', icon: 'plug', label: t('shell.connect'), run: () => (connectUi.picker = true) },
])
const tip = computed(() => [t('shell.create'), ...entries.value.map((e) => withKeys(e.label, e.keys))].join('\n'))

/** The menu closes first and gives the keyboard to its button, so that what the entry opens returns it there. */
function run(entry: Entry): void {
  menu.value?.close()
  entry.run()
}
</script>

<template>
  <MenuButton
    ref="menu"
    class="new-tab"
    :tip="tip"
    :label="t('shell.create')"
    button-class="btn tool tool-new"
    button-testid="bar-new"
    menu-testid="bar-new-items"
    menu-class="tool-menu"
  >
    <template #button><Icon name="plus" /></template>
    <button
      v-for="entry in entries"
      :key="entry.id"
      type="button"
      class="menu-item"
      data-menu-item
      role="menuitem"
      :aria-haspopup="entry.id === 'new-terminal' ? undefined : 'dialog'"
      :data-testid="entry.id"
      @click="run(entry)"
    >
      <Icon :name="entry.icon" /><span class="menu-label">{{ entry.label }}</span>
      <span class="menu-keys" aria-hidden="true">{{ keysOf(entry.keys) }}</span>
    </button>
  </MenuButton>
</template>
