<script setup lang="ts">
// The menu of the content under the pointer (webview-defaults.ts), in place of the WebView's own: Copy for selected text
// anywhere; in a terminal also Paste, while it takes the person's keys, Select all and Search. What cannot be done now is not
// listed, so the first entry, which has the keyboard, is the likely one. Entries about the terminal as a whole go after the
// rule.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { notify } from '../notify'
import { readClipboard, writeClipboard } from '../terminal-clipboard'
import { contentMenu } from '../webview-defaults'
import { keysOf } from '../keyboard'
import { canSearch, searchTerminal, workspace } from '../workspace'
import Icon from './ui/Icon.vue'
import PointMenu from './ui/PointMenu.vue'

const { t } = useI18n()
const menu = ref<InstanceType<typeof PointMenu> | null>(null)
watch(contentMenu, (at) => at && void menu.value?.show(at.x, at.y))

function copy(): void {
  const text = contentMenu.value?.text
  menu.value?.close()
  if (text) void writeClipboard(text).catch(() => navigator.clipboard.writeText(text).catch(() => {}))
}
/** As if pasted with the keys: xterm.js puts it in brackets for the programs that ask for that. */
async function paste(): Promise<void> {
  const term = contentMenu.value?.terminal
  menu.value?.close()
  if (!term) return
  try {
    const text = await readClipboard()
    if (text) term.paste(text)
  } catch {
    notify({ key: 'paste', tone: 'info', icon: 'info', title: t('contentMenu.noPaste.title'), text: t('contentMenu.noPaste.text'), timeout: 10000, testid: 'toast-paste' })
  }
}
function selectAll(): void {
  const term = contentMenu.value?.terminal
  menu.value?.close()
  term?.selectAll()
}
const searched = computed(() => workspace.tabs.find((tab) => tab.session.term === contentMenu.value?.terminal))
/** The menu goes first and gives the keyboard back to the terminal; then the search takes it. */
function search(): void {
  const tab = searched.value
  menu.value?.close()
  searchTerminal(tab)
}
</script>

<template>
  <PointMenu ref="menu" testid="content-menu" :label="t(contentMenu?.terminal ? 'contentMenu.terminal' : 'contentMenu.text')" @closed="contentMenu = null">
    <button v-if="contentMenu?.text" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="content-copy" @click="copy">
      <Icon name="copy" /><span class="menu-label">{{ t('contentMenu.copy') }}</span><span class="menu-keys" aria-hidden="true">{{ contentMenu.terminal ? 'Ctrl+Shift+C' : 'Ctrl+C' }}</span>
    </button>
    <template v-if="contentMenu?.terminal">
      <button v-if="!contentMenu.terminal.options.disableStdin" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="content-paste" @click="paste">
        <Icon name="paste" /><span class="menu-label">{{ t('contentMenu.paste') }}</span><span class="menu-keys" aria-hidden="true">Ctrl+Shift+V</span>
      </button>
      <hr v-if="contentMenu.text || !contentMenu.terminal.options.disableStdin" aria-hidden="true" class="menu-rule" />
      <button type="button" class="menu-item" data-menu-item role="menuitem" data-testid="content-select-all" @click="selectAll">
        <Icon name="selectAll" /><span class="menu-label">{{ t('contentMenu.selectAll') }}</span>
      </button>
      <button v-if="canSearch(searched)" type="button" class="menu-item" data-menu-item role="menuitem" data-testid="content-search" @click="search">
        <Icon name="search" /><span class="menu-label">{{ t('contentMenu.search') }}</span><span class="menu-keys" aria-hidden="true">{{ keysOf('search') }}</span>
      </button>
    </template>
  </PointMenu>
</template>
