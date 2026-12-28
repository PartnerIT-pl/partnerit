<script setup lang="ts">
// The menu of the tab that is worked in, beside the "+": what can be shown beside it, how the two are laid out, and its
// name, and its way to another window. It is always here while a tab is open, so both are found without a shortcut or the right button (TabMenu.vue has
// them too, on each tab). Over a view it is about the terminal or session shown last.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { keysOf, withKeys } from '../keyboard'
import { inPair, type Direction } from '../split'
import { tabCli, tabDetail, tabIcon, tabTitle } from '../tab-name'
import { activate, focusActiveTerminal, leaveSplit, naming, paneTab, showBeside, split, splitLayout, stripTabs, swapPanes, twoShown, type AnyTab } from '../workspace'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'
import MenuButton from './ui/MenuButton.vue'
import TabWindowEntries from './TabWindowEntries.vue'

const { t } = useI18n()
const menu = ref<InstanceType<typeof MenuButton> | null>(null)
const tab = computed(() => paneTab())
const paired = computed(() => inPair(split.pair, tab.value?.key ?? null))
const others = computed(() => stripTabs().filter((x) => x.key !== tab.value?.key).sort((a, b) => a.key - b.key))
const DIRECTIONS: Direction[] = ['columns', 'rows']

/** The arrangement changes and the keyboard goes to the pane that is worked in: what was done is done, typing goes on. */
function arrange(change: () => void): void {
  menu.value?.close()
  change()
  requestAnimationFrame(() => focusActiveTerminal())
}
/** Of a pair that waits behind a view or another tab, the choice brings it back. */
function choose(direction: Direction): void {
  arrange(() => {
    split.direction = direction
    if (tab.value) activate(tab.value.key)
  })
}
const beside = (other: AnyTab) => arrange(() => showBeside(other.key, tab.value?.key))
function toDivider(): void {
  menu.value?.close()
  document.getElementById('split-divider')?.focus()
}
function rename(): void {
  menu.value?.close()
  naming.key = tab.value?.key ?? null
}
</script>

<template>
  <MenuButton
    v-if="tab"
    ref="menu"
    class="split-menu"
    :tip="withKeys(t('split.entry'), 'split')"
    :label="t('split.entry')"
    button-class="btn tool tool-new"
    button-testid="bar-split"
    menu-testid="bar-split-items"
    menu-class="tool-menu"
  >
    <template #button><Icon name="columns" /></template>
    <template v-if="paired">
      <div role="group" :aria-label="t('split.entry')">
        <button v-for="d in DIRECTIONS" :key="d" type="button" class="menu-item" data-menu-item role="menuitemradio" :aria-checked="split.direction === d" :data-testid="`split-${d}`" @click="choose(d)">
          <Icon :name="d" /><span class="menu-label">{{ t(`split.${d}`) }}</span><Icon v-if="split.direction === d" name="check" class="menu-check" />
        </button>
      </div>
      <p v-if="splitLayout !== split.direction" class="menu-note" data-testid="split-no-room">{{ t(`split.noRoom.${splitLayout === 'one' ? 'one' : split.direction}`) }}</p>
      <hr aria-hidden="true" class="menu-rule" />
      <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="split-swap" @click="arrange(swapPanes)">
        <Icon name="swap" /><span class="menu-label">{{ t('split.swap') }}</span>
      </button>
      <button v-if="twoShown()" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="split-move" @click="toDivider">
        <Icon name="resize" /><span class="menu-label">{{ t('split.divider') }}</span>
      </button>
      <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="split-leave" @click="arrange(() => leaveSplit(tab!.key))">
        <Icon name="single" /><span class="menu-label">{{ t('split.leaveNamed', { name: tabTitle(t, tab) }) }}</span>
        <span class="menu-keys" aria-hidden="true">{{ keysOf('split') }}</span>
      </button>
    </template>
    <div v-else-if="others.length" role="group" :aria-label="t('split.besideTitle', { name: tabTitle(t, tab) })">
      <div class="menu-title" aria-hidden="true">{{ t('split.besideTitle', { name: tabTitle(t, tab) }) }}</div>
      <button v-for="other in others" :key="other.key" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="split-beside" :data-key="other.key" @click="beside(other)">
        <CliMark v-if="tabCli(other)" :cli="tabCli(other)!" />
        <Icon v-else :name="tabIcon(other)" />
        <span class="menu-label">{{ tabTitle(t, other) }}<span v-if="tabDetail(t, other)" class="muted"> · {{ tabDetail(t, other) }}</span></span>
      </button>
    </div>
    <p v-else class="menu-note" data-testid="split-none">{{ t('split.none') }}</p>
    <hr aria-hidden="true" class="menu-rule" />
    <TabWindowEntries :tab="tab" @choose="(then) => (menu?.close(), then())" />
    <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="split-name" @click="rename">
      <Icon name="pencil" /><span class="menu-label">{{ t('tabName.entryNamed', { name: tabTitle(t, tab) }) }}</span>
    </button>
  </MenuButton>
</template>
