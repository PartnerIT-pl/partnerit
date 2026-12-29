<script setup lang="ts">
// Two tabs together, at the start of the strip, before the first tab: what can be shown beside the tab that is worked in, and how
// the two are laid out. It is there while the strip has two tabs or more (owner, 2026-12-29) and does not scroll with them, so it is
// found without a shortcut or the right button. Where the other tabs are views, which are shown alone (split.ts), it is disabled and its hint
// says what is missing. The name of a tab and its
// way to another window are in the tab's own menu (TabMenu.vue). Over a view it is about the terminal or session shown last.
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { keysOf, withKeys } from '../keyboard'
import { inPair, type Direction } from '../split'
import { tabCli, tabDetail, tabIcon, tabTitle } from '../tab-name'
import { activate, focusActiveTerminal, leaveSplit, paneTab, showBeside, split, splitLayout, paneTabs, swapPanes, twoShown, type StripTab } from '../workspace'
import CliMark from './ui/CliMark.vue'
import Icon from './ui/Icon.vue'
import MenuButton from './ui/MenuButton.vue'

const { t } = useI18n()
const menu = ref<InstanceType<typeof MenuButton> | null>(null)
const tab = computed(() => paneTab())
const paired = computed(() => inPair(split.pair, tab.value?.key ?? null))
const others = computed(() => paneTabs().filter((x) => x.key !== tab.value?.key).sort((a, b) => a.key - b.key))
/** There is a tab to show beside this one, or two are together already. */
const usable = computed(() => Boolean(tab.value && (paired.value || others.value.length)))
watch(usable, (now) => now || menu.value?.close())
// It goes with the tab before the last one: the keyboard, when it was here or in the menu, goes to the tab that is left.
onBeforeUnmount(() => {
  if (document.activeElement?.closest('.split-menu')) void nextTick(() => document.querySelector<HTMLElement>('[role=tab][aria-selected=true]')?.focus())
})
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
const beside = (other: StripTab) => arrange(() => showBeside(other.key, tab.value?.key))
function toDivider(): void {
  menu.value?.close()
  document.getElementById('split-divider')?.focus()
}
</script>

<template>
  <MenuButton
    ref="menu"
    class="split-menu"
    :tip="usable ? withKeys(t('split.entry'), 'split') : t('split.none')"
    :label="t('split.entry')"
    button-class="btn tool tool-new"
    button-testid="bar-split"
    menu-testid="bar-split-items"
    menu-class="tool-menu"
    from-start
    :disabled="!usable"
  >
    <template #button><Icon name="columns" /></template>
    <template v-if="tab && paired">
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
    <div v-else-if="tab" role="group" :aria-label="t('split.besideTitle', { name: tabTitle(t, tab) })">
      <div class="menu-title" aria-hidden="true">{{ t('split.besideTitle', { name: tabTitle(t, tab) }) }}</div>
      <button v-for="other in others" :key="other.key" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="split-beside" :data-key="other.key" @click="beside(other)">
        <CliMark v-if="tabCli(other)" :cli="tabCli(other)!" />
        <Icon v-else :name="tabIcon(other)" />
        <span class="menu-label">{{ tabTitle(t, other) }}<span v-if="tabDetail(t, other)" class="muted"> · {{ tabDetail(t, other) }}</span></span>
      </button>
    </div>
  </MenuButton>
</template>
