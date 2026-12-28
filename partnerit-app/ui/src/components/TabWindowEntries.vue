<script setup lang="ts">
// The entries of a tab's menus that take it to another window (tab-moves.ts): in the main window into a new one, in a window
// of tabs first back to the main window; and into each other window of tabs that is open. A tab that cannot go now has a
// line that says when it can, in place of the entries. A display session has no entries: it has its own (DisplayPanel.vue).
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { moveTab, moving, otherWindows, placedTitle, whyStuck } from '../tab-moves'
import { isTabWindow } from '../window-kind'
import { stripTabs, type AnyTab } from '../workspace'
import Icon from './ui/Icon.vue'

const props = defineProps<{ tab: AnyTab }>()
/** The menu closes first; `run` is what the entry does then. */
const emit = defineEmits<{ choose: [run: () => void] }>()
const { t } = useI18n()
const away = isTabWindow()
const why = computed(() => (moving.has(props.tab.key) ? 'moving' : whyStuck(props.tab)))
const others = computed(() => otherWindows().map(({ window, tabs }) => ({ window, name: tabs.length > 1 ? t('tabWindow.andMore', { name: placedTitle(tabs[0]), n: tabs.length - 1 }) : placedTitle(tabs[0]) })))
/** The only tab of a window of tabs has a window of its own already. */
const alone = computed(() => away && stripTabs().length === 1)
const go = (to: string) => {
  const { key } = props.tab
  emit('choose', () => void moveTab(key, to))
}
</script>

<template>
  <template v-if="why !== 'display'">
    <p v-if="why" class="menu-note" data-testid="tab-window-stuck">{{ t(`tabWindow.stuck.${why}`) }}</p>
    <template v-else>
      <button v-if="away" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-window-back" @click="go('main')">
        <Icon name="inTab" /><span class="menu-label">{{ t('tabWindow.toMain') }}</span>
      </button>
      <button v-if="!alone" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-window-new" @click="go('new')">
        <Icon name="appWindow" /><span class="menu-label">{{ t('tabWindow.toNew') }}</span>
      </button>
      <button v-for="other in others" :key="other.window" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="tab-window-to" :data-window="other.window" @click="go(other.window)">
        <Icon name="appWindow" /><span class="menu-label">{{ t('tabWindow.toWindow', { name: other.name }) }}</span>
      </button>
    </template>
  </template>
</template>
