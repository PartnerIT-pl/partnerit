<script setup lang="ts">
// The question before a retired way in is deleted for good (access-delete.ts), in the entry's own row, as the one before a
// note is deleted (KbNotes.vue): it names the way in and what it leads to, and says what goes with it, what stays, and that the
// way in can be recorded again. The keyboard starts on the safe answer; Escape keeps the entry. No name is typed: that is for
// whole hosts and systems.
import { onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ApiError } from '../api'
import { kbErrorText } from '../kb-text'
import { showWhole } from '../scroll-ends'
import { isStandalone } from '../state'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{ /** The entry's row, for the ids. */ row: string; way: string; name: string; busy: boolean; problem: ApiError | null }>()
const emit = defineEmits<{ keep: []; remove: [] }>()
const { t, te } = useI18n()
const root = ref<HTMLElement | null>(null)
const safe = ref<HTMLButtonElement | null>(null)
onMounted(() => {
  safe.value?.focus({ preventScroll: true })
  void showWhole(() => root.value)
})
// The reason comes in right above the buttons: both are in view, also where the whole question is taller than the window.
watch(() => props.problem, (now) => now && void showWhole(() => root.value?.querySelector<HTMLElement>('.actions') ?? null))
</script>

<template>
  <div ref="root" class="message access-delete" data-tone="warning" role="group" :aria-labelledby="`${row}-ask`" :aria-describedby="`${row}-ask-text`" data-testid="access-delete-ask" @keydown.escape.prevent.stop="busy || emit('keep')">
    <Icon name="alert" />
    <div class="stack">
      <p :id="`${row}-ask`" class="access-delete-title"><PlainText :text="t('connect.delete.ask', { way, name })" /></p>
      <p :id="`${row}-ask-text`">{{ t(isStandalone() ? 'connect.delete.goesLocal' : 'connect.delete.goesServer') }} {{ t('connect.delete.again') }}</p>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="access-delete-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, problem) }}</span></p>
      <div class="actions">
        <button ref="safe" type="button" class="btn btn-sm" data-testid="access-delete-keep" @click="busy || emit('keep')">{{ t('connect.delete.keep') }}</button>
        <ApproveButton own class="btn btn-sm btn-danger" :busy="busy" data-testid="access-delete-ok" @approve="emit('remove')"><Icon name="trash" />{{ t('connect.delete.ok') }}</ApproveButton>
      </div>
    </div>
  </div>
</template>
