<script setup lang="ts">
// The "Start agent" dialog: which CLI and in which directory. The agent then runs in a new tab, guarded by the
// application; errors of the start (CLI not installed, no such directory) are shown in that tab. Mounted only while
// open; Escape, a click outside and Cancel close it.
import { useI18n } from 'vue-i18n'
import { openAgentTab } from '../workspace'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()

// The last choice stays while the window is open (module state outlives the dialog).
const cli = choice.cli
const directory = choice.directory

function start(): void {
  openAgentTab(cli.value, directory.value.trim())
  emit('close')
}
</script>

<script lang="ts">
import { ref } from 'vue'
import type { AgentCli } from '../api'

// `~` is the home directory (Rust resolves it).
const choice = { cli: ref<AgentCli>('claude'), directory: ref('~') }
</script>

<template>
  <ModalDialog labelledby="agent-start-title" closedby="any" @cancel="emit('close')" @dismissed="emit('close')">
    <form class="modal-body" data-testid="agent-start" @submit.prevent="start">
      <div class="modal-head">
        <Icon name="agent" />
        <h2 id="agent-start-title">{{ t('agent.start.title') }}</h2>
      </div>
      <ScrollArea :label="t('agent.start.options')">
      <fieldset class="choices">
        <legend>{{ t('agent.start.cli') }}</legend>
        <label v-for="c in (['claude', 'copilot'] as const)" :key="c" class="choice">
          <input v-model="cli" type="radio" name="agent-cli" :value="c" :data-testid="`agent-cli-${c}`" />
          {{ t(`agent.cli.${c}`) }}
        </label>
      </fieldset>
      <FormField id="agent-directory" :label="t('agent.start.directory')" :hint="t('agent.start.directoryHelp')">
        <template #default="{ describedby }">
          <input
            id="agent-directory"
            v-model="directory"
            name="agent-directory"
            type="text"
            class="input mono"
            data-testid="agent-directory"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            autofocus
            :aria-describedby="describedby"
          />
        </template>
      </FormField>
      <p class="message" data-tone="info"><Icon name="shieldCheck" /><span>{{ t('agent.start.guardHelp') }}</span></p>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" data-testid="agent-start-cancel" @click="emit('close')">{{ t('agent.start.cancel') }}</button>
        <button type="submit" class="btn btn-primary" data-testid="agent-start-submit">{{ t('agent.start.submit') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
