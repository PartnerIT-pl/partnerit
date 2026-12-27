<script setup lang="ts">
// The "Start agent" dialog: which CLI and in which directory. The agent then runs in a new tab, guarded by the
// application; errors of the start (CLI not installed, no such directory) are shown in that tab. Each CLI says its
// state on the PartnerIT core in use, and one the core would refuse says what to do on the core's computer. A directory
// that is not there is said under its field, as the dialog opens (the remembered one may have gone) and while it is
// typed; the start is still offered, the core decides. Mounted only while open; Escape, a click outside and Cancel close it.
//
// Once there are workspaces, the person also says in which one the agent works, with one sentence of what that means: it
// cannot be changed while the agent runs. This dialog is the only place where an agent's workspace is chosen (job-lmk7). It
// proposes the workspace of the last start on the core in use (none until then); opened by "Give to an agent" it names the
// issue and proposes the workspace of its system, since only there the agent can read it.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { AGENT_CLIS, agentChoice, agentClis, agentWorkspace, agentDefault, agentDirectoryState, agentProblemParts, checkAgentChoice, checkAgentDirectory, cliAdvice, cliRefusal, cliStateParts, cliTone, readAgentDefaultDirectory, runsWithoutLogin } from '../agent-clis'
import type { AgentCli, AgentCliState } from '../api'
import { codeParts } from '../code-parts'
import { kb, readRegistryLists, systemRow } from '../kb'
import { showView, ui } from '../panels'
import { showFirst } from '../scroll-ends'
import { app } from '../state'
import { openAgentTab } from '../workspace'
import { hasWorkspaces, lastStarted, pathText, reaches, rememberStarted, rowById, scope, tree, within } from '../workspace-scope'
import CliMark from './ui/CliMark.vue'
import CodeText from './ui/CodeText.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'
import WorkspaceSelect from './WorkspaceSelect.vue'

const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()

// The last choice stays while the window is open (module state outlives the dialog).
const cli = agentChoice.cli
const directory = agentChoice.directory

// The state of each CLI on the core in use, read as the dialog opens. A CLI the core would refuse (it cannot run there,
// is not installed or not logged in) is said under the choice with what to do; the start is still offered, and the tab says the refusal.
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
  if (!state) return null
  const refusal = cliRefusal(t, state)
  if (refusal) return { refused: true, text: refusal.text, advice: refusal.fix }
  const advice = cliAdvice(t, state)
  return advice && runsWithoutLogin(state) ? { refused: false, text: t('agent.start.freeOnly', { cli: t(`agent.cli.${cli.value}`) }), advice } : null
})

// What is known against the remembered CLI is read before the directory, which has the keyboard: in a small window the field
// would scroll it away. Only as the dialog opens, until the person chooses or types.
const noteEl = ref<HTMLElement | null>(null)
let opening = true
const noteFirst = () => {
  if (!opening || !noteEl.value?.closest('dialog')?.open) return
  opening = false
  showFirst(noteEl.value)
  // Where neither the field nor the chosen CLI fits beside the message, the keyboard rests on the message: it is never out of view.
  const box = noteEl.value.closest('.modal-body')!
  const row = box.querySelector(':scope > .actions')!.getBoundingClientRect()
  const at = document.activeElement?.getBoundingClientRect()
  if (at && (at.top < box.getBoundingClientRect().top || at.bottom > row.top)) noteEl.value.focus({ preventScroll: true })
}
// The keyboard starts in the directory field, the one thing to type. Where the dialog has no room for its title and that field
// together (a small window at a large text size), it would open scrolled past the title and the choice of the CLI: there the
// keyboard starts on the chosen CLI, at the top.
const directoryInput = ref<HTMLInputElement | null>(null)
function openAtTop(): void {
  const field = directoryInput.value
  const box = field?.closest('dialog')
  if (!opening || !field || !box?.open || document.activeElement !== field) return
  for (const e of box.querySelectorAll('.modal-body, .modal-scroll')) e.scrollTop = 0
  const row = box.querySelector('.modal-body > .actions')!.getBoundingClientRect()
  if (field.getBoundingClientRect().bottom + field.offsetHeight / 2 > row.top) box.querySelector<HTMLInputElement>('.agent-clis input:checked')?.focus()
}
onMounted(() => {
  openAtTop()
  noteFirst()
})
// What is known about the CLIs and the path under the field come in as the dialog opens, and take room.
watch(() => [agentClis.list, agentDefault.path], () => requestAnimationFrame(openAtTop), { flush: 'post' })
// A notice that comes in later pushes the field down: the dialog brings the field back first (scroll-ends.ts, in the next frame),
// so where both have room both are in view.
watch(noteEl, () => requestAnimationFrame(() => requestAnimationFrame(noteFirst)), { flush: 'post' })
watch([cli, directory], () => (opening = false), { flush: 'sync' })

// Where an empty field leads on the core in use, read as the dialog opens and again when the core in use changes. The
// path is said under the field, never put into it: a typed path must exist and is not created.
// An agent of a workspace has a folder of its own there.
const issue = ui.agentIssue
/** The workspace of the last start, until the person chooses here: the list may still be on its way when the dialog opens. */
const picked = ref(false)
const workspace = agentWorkspace
workspace.value = issue ? '' : lastStarted()
watch(lastStarted, (id) => !issue && !picked.value && (workspace.value = id))
/** The proposal for an issue needs the registry: until it is read the start leaves the choice to the core (its rule is the same). */
const proposed = ref(!issue)
/** The workspaces that hold the whole database of the issue; null: none does, so only an agent without one reads it. */
const issueIn = (id: string): boolean => {
  if (!issue || !id) return true
  const of = issue.target
  if (of.kind === 'general') return false
  const systems = of.kind === 'system' ? kb.systems.filter((s) => s.id === of.id) : kb.systems.filter((s) => of.id !== null && s.areas.includes(of.id))
  return systems.length > 0 && systems.every((s) => reaches(id, [s.workspace]))
}
if (issue && hasWorkspaces()) {
  const propose = () => {
    if (proposed.value) return
    proposed.value = true
    // The narrowest place where the issue can be read: the workspace of its system, also when the last start was in a wider one.
    if (issue.target.kind === 'system') workspace.value = systemRow(issue.target.id!)?.workspace ?? ''
    else if (!issueIn(workspace.value)) workspace.value = ''
  }
  // Read already where the person came from: a system's page or the list of issues.
  if (kb.systems.length) propose()
  else void readRegistryLists().then(propose)
}
const unreadable = computed(() => Boolean(issue && hasWorkspaces() && workspace.value && kb.systems.length && !issueIn(workspace.value)))
const meaning = computed(() => {
  const w = rowById(workspace.value)
  return w ? t(within(w.id).size > 1 ? 'workspaces.start.inWithInside' : 'workspaces.start.in', { name: pathText(w) }) : t('workspaces.start.everywhere')
})
// The workspace went away while the dialog was open.
watch(tree, () => {
  if (scope.loaded && workspace.value && !rowById(workspace.value)) workspace.value = ''
})

watch(
  () => [app.state?.active_core ?? null, workspace.value] as const,
  ([core, w]) => void readAgentDefaultDirectory(core, w || undefined),
  { immediate: true },
)
const directoryHint = computed(() =>
  agentDefault.path && agentDefault.core === (app.state?.active_core ?? null)
    ? codeParts(t, agentDefault.exists ? 'agent.start.directoryDefault' : 'agent.start.directoryDefaultMissing', { path: agentDefault.path, home: '~' })
    : codeParts(t, 'agent.start.directoryHelp', { home: '~' }),
)

function start(): void {
  // The issue's view covers the terminals: the agent that got it is what the person wants to see now.
  if (issue) showView(null)
  // The next start proposes the same workspace.
  if (hasWorkspaces() && proposed.value) rememberStarted(workspace.value)
  openAgentTab(cli.value, directory.value.trim(), undefined, {
    // null: the person chose none. Left out, the core would choose the workspace of the issue's system by itself.
    ...(hasWorkspaces() && proposed.value ? { workspace: workspace.value || null } : {}),
    ...(issue ? { issue: { target: { ...issue.target }, id: issue.id } } : {}),
  })
  emit('close')
}
</script>

<template>
  <ModalDialog labelledby="agent-start-title" closedby="any" @cancel="emit('close')" @dismissed="emit('close')">
    <form class="modal-body" data-testid="agent-start" @submit.prevent="start">
      <div class="modal-head">
        <Icon name="agent" />
        <h2 id="agent-start-title">{{ t(issue ? 'issues.giveTitle' : 'agent.start.title') }}</h2>
      </div>
      <ScrollArea :label="t('agent.start.options')">
      <div v-if="issue" class="agent-issue" data-testid="agent-issue" :data-id="issue.id">
        <p><code>{{ issue.id }}</code> {{ issue.title }}</p>
        <p class="field-hint">{{ t('issues.giveHint') }}</p>
      </div>
      <fieldset class="choices agent-clis">
        <legend>{{ t('agent.start.cli') }}</legend>
        <label v-for="c in AGENT_CLIS" :key="c" class="choice agent-cli">
          <input v-model="cli" type="radio" name="agent-cli" :value="c" :data-testid="`agent-cli-${c}`" />
          <CliMark :cli="c" />
          <span class="agent-cli-name">{{ t(`agent.cli.${c}`) }}</span>
          <span v-if="stateOf(c)" class="choice-note" :data-tone="cliTone(stateOf(c)!)" :data-testid="`agent-cli-state-${c}`"><CodeText :parts="cliStateParts(t, stateOf(c)!)" /></span>
        </label>
      </fieldset>
      <p v-if="note" ref="noteEl" tabindex="-1" class="message" :data-tone="note.refused ? 'warning' : 'info'" :data-testid="note.refused ? 'agent-cli-refusal' : 'agent-cli-limited'">
        <Icon :name="note.refused ? 'alert' : 'info'" />
        <span>{{ note.text }} <CodeText :parts="note.advice" /></span>
      </p>
      <FormField v-if="hasWorkspaces()" id="agent-workspace" :label="t('workspaces.start.label')">
        <template #default="{ describedby }">
          <WorkspaceSelect id="agent-workspace" v-model="workspace" @change="picked = proposed = true" :none="t('workspaces.start.none')" :describedby="[describedby, 'agent-workspace-note'].filter(Boolean).join(' ')" testid="agent-workspace" />
          <p id="agent-workspace-note" class="field-note" data-testid="agent-workspace-note">{{ meaning }}</p>
          <p v-if="unreadable" class="message" data-tone="warning" data-testid="agent-workspace-issue"><Icon name="alert" /><span>{{ t('workspaces.start.issueOutside') }}</span></p>
        </template>
      </FormField>
      <FormField id="agent-directory" :label="t('agent.start.directory')" optional>
        <template #hint>
          <span data-testid="agent-directory-hint" :data-default="agentDefault.path && agentDefault.core === (app.state?.active_core ?? null) ? (agentDefault.exists ? 'exists' : 'missing') : 'unknown'"><CodeText :parts="directoryHint" /></span>
        </template>
        <template #default="{ describedby }">
          <input
            id="agent-directory"
            ref="directoryInput"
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
