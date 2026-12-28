<script setup lang="ts">
// The list of keyboard shortcuts (the same table the window uses, keyboard.ts), with the keys that are not shortcuts
// but matter: Delete, F2 and Shift+F10 on a tab, Escape, F6. The heading and the close button stay in view; the list scrolls.
import { useI18n } from 'vue-i18n'
import { shortcutsAvailable } from '../keyboard'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'
import Icon from './ui/Icon.vue'

const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()

const rows = new Map<string, { id: string; keys: string[][] }>([
  ...shortcutsAvailable().map((s) => ({ id: s.id, keys: [s.keys] })),
  // Handled by the terminal itself (terminal-session.ts).
  { id: 'copy', keys: [['Ctrl', 'Shift', 'C']] },
  { id: 'paste', keys: [['Ctrl', 'Shift', 'V']] },
  { id: 'regionOutside', keys: [['F6'], ['Shift', 'F6']] },
  // Handled by the view of a remote desktop while the user has control (desktop-session.ts): the keys of Microsoft's
  // Remote Desktop client for what the local system would catch.
  { id: 'remoteCtrlAltDel', keys: [['Ctrl', 'Alt', 'End']] },
  { id: 'remoteSwitch', keys: [['Alt', 'Page Up'], ['Alt', 'Page Down']] },
  { id: 'remoteStart', keys: [['Alt', 'Home']] },
  { id: 'deleteTab', keys: [['Delete']] },
  { id: 'nameTab', keys: [['F2']] },
  { id: 'tabMenu', keys: [['Shift', 'F10']] },
  { id: 'escape', keys: [['Escape']] },
].map((r) => [r.id, r]))

// By where the person is when they need the key. A shortcut that is in no group here lands in the second one, so a new
// one is never missing from the list.
const PLACES: Record<string, string[]> = {
  start: ['newTerminal', 'startAgent', 'connect', 'nextTab', 'previousTab', 'split', 'closeTab', 'deleteTab', 'nameTab', 'tabMenu', 'desktopControl'],
  views: ['approvals', 'sessions', 'audit', 'incidents', 'issues', 'knowledge', 'sync', 'nextRegion', 'previousRegion', 'regionOutside', 'escape', 'shortcuts'],
  terminal: ['copy', 'paste', 'search'],
  remote: ['remoteCtrlAltDel', 'remoteSwitch', 'remoteStart'],
}
const placed = new Set(Object.values(PLACES).flat())
const groups = Object.entries(PLACES).map(([id, ids]) => ({
  id,
  rows: [...ids, ...(id === 'views' ? [...rows.keys()].filter((k) => !placed.has(k)) : [])].flatMap((k) => rows.get(k) ?? []),
})).filter((g) => g.rows.length)
</script>

<template>
  <ModalDialog labelledby="shortcuts-title" closedby="any" wide @cancel="emit('close')" @dismissed="emit('close')">
    <div class="modal-body" data-testid="shortcuts-dialog">
      <div class="modal-head">
        <Icon name="keyboard" />
        <h2 id="shortcuts-title">{{ t('keys.title') }}</h2>
        <button type="button" class="btn btn-quiet btn-sm" autofocus data-testid="shortcuts-close" @click="emit('close')">
          <Icon name="x" />{{ t('keys.close') }}
        </button>
      </div>
      <p class="muted">{{ t('keys.intro') }}</p>
      <ScrollArea :label="t('keys.list')">
        <div class="keys-groups">
          <section v-for="g in groups" :key="g.id" class="keys-group" :aria-labelledby="`keys-${g.id}`" :data-group="g.id">
            <h3 :id="`keys-${g.id}`">{{ t(`keys.group.${g.id}`) }}</h3>
            <dl class="keys-list">
              <div v-for="r in g.rows" :key="r.id" class="keys-row" :data-shortcut="r.id">
                <dt>{{ t(`keys.${r.id}`) }}</dt>
                <dd>
                  <template v-for="(combo, i) in r.keys" :key="i">
                    <span v-if="i" class="muted keys-or">{{ t('keys.or') }}</span>
                    <span class="keys-combo"><kbd v-for="k in combo" :key="k">{{ k }}</kbd></span>
                  </template>
                </dd>
              </div>
            </dl>
          </section>
        </div>
      </ScrollArea>
    </div>
  </ModalDialog>
</template>
