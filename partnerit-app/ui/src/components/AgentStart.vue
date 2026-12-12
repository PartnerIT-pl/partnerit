<script setup lang="ts">
// The "Start agent" dialog: which CLI and in which directory. The agent then runs in a new tab, guarded by the
// application; errors of the start (CLI not installed, no such directory) are shown in that tab. Each CLI says its
// state on the PartnerIT core in use, and one the core would refuse says what to do on the core's computer. Mounted
// only while open; Escape, a click outside and Cancel close it.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { agentClis, cliAdvice, cliStateText, cliTone, readAgentClis } from '../agent-clis'
import type { AgentCliState } from '../api'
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

// The state of each CLI on the core in use, read as the dialog opens. A CLI the core would refuse (not installed, not
// logged in) is said under the choice with what to do; the start is still offered, and the tab says the refusal.
void readAgentClis()
const stateOf = (c: AgentCli): AgentCliState | undefined => agentClis.list?.find((s) => s.cli === c)
const refusal = computed(() => {
  const state = stateOf(cli.value)
  const advice = state ? cliAdvice(t, state) : null
  return state && advice ? { state, advice } : null
})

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
          <span>
            {{ t(`agent.cli.${c}`) }}
            <span v-if="stateOf(c)" class="choice-note" :data-tone="cliTone(stateOf(c)!)" :data-testid="`agent-cli-state-${c}`">{{ cliStateText(t, stateOf(c)!) }}</span>
          </span>
        </label>
      </fieldset>
      <p v-if="refusal" class="message" data-tone="warning" data-testid="agent-cli-refusal">
        <Icon name="alert" />
        <span>
          {{ t(refusal.state.installed ? 'agent.start.notLoggedIn' : 'agent.start.notInstalled', { cli: t(`agent.cli.${cli}`) }) }}
          {{ refusal.advice.before }} <code class="core-literal">{{ refusal.advice.literal }}</code>{{ refusal.advice.after }}
        </span>
      </p>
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
