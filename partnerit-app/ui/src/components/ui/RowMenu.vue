<script setup lang="ts">
// The menu of one row of a list: what is done to the row less often than its own buttons (MenuButton.vue has the
// keyboard). Its button is the three dots, named after the row ("More actions for web-01.example.test"). An action that
// can do harm stands last, `apart` from the others, and asks before it acts; it is not red here (the rule for red is at
// `.btn-danger`). The keyboard is back on the button before an action runs, so a dialog the action opens returns there.
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon, { type IconName } from './Icon.vue'
import MenuButton from './MenuButton.vue'

export interface RowAction {
  label: string
  icon: IconName
  testid: string
  run: () => void
  /** The action opens a dialog. */
  dialog?: boolean
  /** A line above it sets it apart. */
  apart?: boolean
}

defineProps<{ /** The row, as its heading names it. */ of: string; actions: RowAction[]; testid?: string }>()
const { t } = useI18n()
const menu = ref<InstanceType<typeof MenuButton> | null>(null)

function choose(a: RowAction): void {
  menu.value?.close()
  a.run()
}
</script>

<template>
  <MenuButton ref="menu" :tip="t('common.moreActions', { of })" :label="t('common.moreActions', { of })" button-class="btn btn-sm btn-icon row-menu" :button-testid="testid">
    <template #button><Icon name="more" /></template>
    <template v-for="a in actions" :key="a.testid">
      <hr v-if="a.apart" aria-hidden="true" class="menu-rule" />
      <button type="button" class="menu-item" data-menu-item role="menuitem" :aria-haspopup="a.dialog ? 'dialog' : undefined" :data-testid="a.testid" @click="choose(a)">
        <Icon :name="a.icon" /><span>{{ a.label }}</span>
      </button>
    </template>
  </MenuButton>
</template>
