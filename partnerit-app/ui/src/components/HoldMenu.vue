<script setup lang="ts">
// What a held answer to a menu chooses (held-menu.ts), in the place where a card shows the command: the entry's words first, quoted
// from the screen in the box of a command, then what is sent. Words that are not known are said to be so in the same place.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { sentOf, type HeldMenu } from '../held-menu'
import { plain } from '../excerpt-lines'
import { vMore } from '../scroll-ends'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{ menu: HeldMenu; command: string; idBase: string }>()
const { t } = useI18n()
const label = computed(() => {
  if (props.menu.words === null) return t('approvals.menu.whatUnread')
  if (props.menu.how === 'several') return t('approvals.menu.whatSeveral')
  return t(props.menu.question === null ? 'approvals.menu.what' : 'approvals.menu.whatAnswer')
})
const unread = computed(() => {
  if (props.menu.unread === 'hidden') return props.menu.row === null ? t('approvals.menu.hidden') : t('approvals.menu.hiddenRow', { row: props.menu.row })
  return props.menu.key ? t('approvals.menu.notOnScreenKey', { key: plain(props.menu.key) }) : t('approvals.menu.notOnScreen')
})
</script>

<template>
  <div class="hold-menu" data-testid="hold-menu" :data-how="menu.how" :data-unread="menu.unread ?? undefined">
    <template v-if="menu.question !== null">
      <p class="hold-label">{{ t('approvals.menu.question') }}</p>
      <pre v-more class="command" data-testid="hold-menu-question" tabindex="0"><PlainText :text="menu.question" lines /></pre>
    </template>
    <p class="hold-label" :id="`${idBase}-what`">{{ label }}</p>
    <pre v-if="menu.words !== null" v-more class="command hold-menu-words" :id="`${idBase}-words`" data-testid="hold-menu-words" tabindex="0"><PlainText :text="menu.words" lines /></pre>
    <p v-else class="hold-menu-unread" :id="`${idBase}-words`" data-testid="hold-menu-unread"><Icon name="alert" /><span>{{ unread }}</span></p>
    <p v-if="menu.how === 'several'" data-testid="hold-menu-several">{{ t('approvals.menu.several') }}</p>
    <p class="hold-menu-sent"><span class="muted">{{ t('approvals.menu.sent') }}</span>{{ ' ' }}<code data-testid="hold-command"><PlainText :text="sentOf(menu, command)" lines /></code></p>
  </div>
</template>
