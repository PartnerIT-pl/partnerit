<script setup lang="ts">
// The "Start agent" dialog: which CLI and in which directory. The agent then runs in a new tab, guarded by the
// application; errors of the start (CLI not installed, no such directory) are shown in that tab. Each CLI says its
// state on the PartnerIT core in use, and one the core would refuse says what to do on the core's computer. A directory
// that is not there is said under its field, as the dialog opens (the remembered one may have gone) and while it is
// typed; the start is still offered, the core decides. Mounted only while open; Escape, a click outside and Cancel close it.
import { computed, onBeforeUnmount, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { AGENT_CLIS, agentChoice, agentClis, agentDefault, agentDirectoryState, agentProblemParts, checkAgentChoice, checkAgentDirectory, cliAdvice, cliStateParts, cliTone, readAgentDefaultDirectory, runsWithoutLogin } from '../agent-clis'
import type { AgentCli, AgentCliState } from '../api'
import { codeParts } from '../code-parts'
import { app } from '../state'
import { openAgentTab } from '../workspace'
import CliMark from './ui/CliMark.vue'
import CodeText from './ui/CodeText.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()

// The last choice stays while the window is open (module state outlives the dialog).
const cli = agentChoice.cli
const directory = agentChoice.directory

// The state of each CLI on the core in use, read as the dialog opens. A CLI the core would refuse (not installed, not
// logged in) is said under the choice with what to do; the start is still offered, and the tab says the refusal.
// OpenCode without a provider is not refused: it runs on its free models, which is said as information.
void checkAgentChoice()
let checking: number | undefined
watch(directory, () => {
  clearTimeout(checking)
  checking = window.setTimeout(() => void checkAgentDirectory(), 400)
})
onBeforeUnmount(() => clearTimeout(checking))
const directoryProblem = computed(() => (agentDirectoryState.value ? agentProblemParts(t, 'directory') : null))
const stateOf = (c: AgentCli): AgentCliState | undefined => agentClis.list?.find((s) => s.cli === c)
const note = computed(() => {
  const state = stateOf(cli.value)
  const advice = state ? cliAdvice(t, state) : null
  if (!state || !advice) return null
  const name = t(`agent.cli.${cli.value}`)
  if (runsWithoutLogin(state)) return { refused: false, text: t('agent.start.freeOnly', { cli: name }), advice }
  return { refused: true, text: t(state.installed ? 'agent.start.notLoggedIn' : 'agent.start.notInstalled', { cli: name }), advice }
})

// Where an empty field leads on the core in use, read as the dialog opens and again when the core in use changes. The
// path is said under the field, never put into it: a typed path must exist and is not created.
watch(
  () => app.state?.active_core ?? null,
  (core) => void readAgentDefaultDirectory(core),
  { immediate: true },
)
const directoryHint = computed(() =>
  agentDefault.path && agentDefault.core === (app.state?.active_core ?? null)
    ? codeParts(t, agentDefault.exists ? 'agent.start.directoryDefault' : 'agent.start.directoryDefaultMissing', { path: agentDefault.path, home: '~' })
    : codeParts(t, 'agent.start.directoryHelp', { home: '~' }),
)

function start(): void {
  openAgentTab(cli.value, directory.value.trim())
  emit('close')
}
</script>

<template>
  <ModalDialog labelledby="agent-start-title" closedby="any" @cancel="emit('close')" @dismissed="emit('close')">
    <form class="modal-body" data-testid="agent-start" @submit.prevent="start">
      <div class="modal-head">
        <Icon name="agent" />
        <h2 id="agent-start-title">{{ t('agent.start.title') }}</h2>
      </div>
      <ScrollArea :label="t('agent.start.options')">
      <fieldset class="choices agent-clis">
        <legend>{{ t('agent.start.cli') }}</legend>
        <label v-for="c in AGENT_CLIS" :key="c" class="choice agent-cli">
          <input v-model="cli" type="radio" name="agent-cli" :value="c" :data-testid="`agent-cli-${c}`" />
          <CliMark :cli="c" />
          <span class="agent-cli-name">{{ t(`agent.cli.${c}`) }}</span>
          <span v-if="stateOf(c)" class="choice-note" :data-tone="cliTone(stateOf(c)!)" :data-testid="`agent-cli-state-${c}`"><CodeText :parts="cliStateParts(t, stateOf(c)!)" /></span>
        </label>
      </fieldset>
      <p v-if="note" class="message" :data-tone="note.refused ? 'warning' : 'info'" :data-testid="note.refused ? 'agent-cli-refusal' : 'agent-cli-limited'">
        <Icon :name="note.refused ? 'alert' : 'info'" />
        <span>{{ note.text }} <CodeText :parts="note.advice" /></span>
      </p>
      <FormField id="agent-directory" :label="t('agent.start.directory')" optional>
        <template #hint>
          <span data-testid="agent-directory-hint" :data-default="agentDefault.path && agentDefault.core === (app.state?.active_core ?? null) ? (agentDefault.exists ? 'exists' : 'missing') : 'unknown'"><CodeText :parts="directoryHint" /></span>
        </template>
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
            :aria-invalid="directoryProblem ? true : undefined"
            :aria-describedby="[directoryProblem && 'agent-directory-problem', describedby].filter(Boolean).join(' ') || undefined"
          />
          <p v-if="directoryProblem" id="agent-directory-problem" class="field-error" data-testid="agent-directory-problem" :data-state="agentDirectoryState?.state">
            <Icon name="alert" /><span><CodeText :parts="directoryProblem" /></span>
          </p>
        </template>
      </FormField>
      <details class="agent-start-more">
        <summary>{{ t('agent.start.guardTitle') }}</summary>
        <p>{{ t('agent.start.guardHelp') }}</p>
      </details>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" data-testid="agent-start-cancel" @click="emit('close')">{{ t('agent.start.cancel') }}</button>
        <button type="submit" class="btn btn-primary" data-testid="agent-start-submit">{{ t('agent.start.submit') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
