<script setup lang="ts">
// The switch of workspaces in the top bar (workspace-scope.ts): one workspace with what is inside it, or "All". It stands
// beside the menu of tools, whose views it narrows (audit, incidents, issues, systems); the tabs, the approvals, the
// sessions and every count are never narrowed. Without workspaces it is not there at all.
//
// While something is narrowed, the button has the workspace's name at every width and the colour of what is chosen, so a
// shorter list is never a surprise; each narrowed view says it once more in its own line (WorkspaceScopeLine.vue). At
// "All" it is as quiet as the tools beside it.
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { announce, notify } from '../notify'
import { ui } from '../panels'
import { choose, chosen, hasWorkspaces, pathText, scope, tree } from '../workspace-scope'
import Icon from './ui/Icon.vue'
import MenuButton from './ui/MenuButton.vue'

const { t } = useI18n()
const menu = ref<InstanceType<typeof MenuButton> | null>(null)
const label = computed(() => (chosen.value ? t('workspaces.switch.on', { name: pathText(chosen.value) }) : t('workspaces.switch.off')))

function pick(id: string | null): void {
  menu.value?.close()
  if ((chosen.value?.id ?? null) === id) return
  choose(id)
  announce(label.value)
}
function manage(): void {
  menu.value?.close()
  ui.workspacesOpen = true
}

// The chosen workspace was deleted by someone else: the lists grew again, and the person is told why.
watch(
  () => scope.gone,
  (gone) => gone && notify({ key: 'workspace-gone', tone: 'info', icon: 'workspace', title: t('workspaces.gone.title', { name: gone.name }), text: t('workspaces.gone.text'), timeout: 15000, testid: 'toast-workspace-gone' }),
)
</script>

<template>
  <MenuButton
    v-if="hasWorkspaces()"
    ref="menu"
    class="workspace-switch"
    :tip="label"
    :label="label"
    :button-class="chosen ? 'btn tool tool-view workspace-on' : 'btn tool tool-view'"
    button-testid="workspace-switch"
    menu-testid="workspace-menu"
    menu-class="workspace-menu"
    :button-attrs="{ 'data-workspace': chosen?.id ?? 'all' }"
  >
    <template #button>
      <Icon name="workspace" /><span :class="chosen ? 'workspace-name' : 'tool-label'">{{ chosen ? chosen.name : t('workspaces.all') }}</span><Icon name="chevronDown" class="workspace-chevron" />
    </template>
    <div role="group" :aria-label="t('workspaces.switch.label')">
      <button type="button" class="menu-item workspace-item" data-menu-item role="menuitemradio" :aria-checked="!chosen" data-testid="workspace-all" @click="pick(null)">
        <Icon :name="chosen ? 'dot' : 'check'" class="core-menu-mark" /><span class="workspace-item-name">{{ t('workspaces.all') }}</span>
      </button>
      <button
        v-for="w in tree"
        :key="w.id"
        type="button"
        class="menu-item workspace-item"
        data-menu-item
        role="menuitemradio"
        :aria-checked="chosen?.id === w.id"
        :aria-label="pathText(w)"
        :style="{ '--depth': w.depth }"
        data-testid="workspace-item"
        :data-workspace="w.id"
        @click="pick(w.id)"
      >
        <Icon :name="chosen?.id === w.id ? 'check' : 'dot'" class="core-menu-mark" /><span class="workspace-item-name">{{ w.name }}</span>
      </button>
    </div>
    <div class="workspace-menu-foot">
      <hr aria-hidden="true" class="menu-rule" />
      <button type="button" class="menu-item" data-menu-item role="menuitem" aria-haspopup="dialog" data-testid="workspace-manage" @click="manage()">
        <Icon name="sliders" /><span>{{ t('workspaces.manage.open') }}</span>
      </button>
    </div>
  </MenuButton>
</template>
