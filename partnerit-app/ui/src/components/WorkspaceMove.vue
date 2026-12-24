<script setup lang="ts">
// "Move to a workspace…" on the page of a system, or of a host without a system. A deliberate act: it changes at once what
// running agents see. The form says it for the place that is chosen, naming the agents that lose the item and those that
// gain it, before the person confirms. A host in systems has no such form: it follows its systems.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type AgentView } from '../api'
import type { HostRow, SystemRow } from '../kb-api'
import { hostName } from '../registry'
import { reaches, reloadWorkspaces, rowById, scope, workspacePath, workspacesApi } from '../workspace-scope'
import { agentInWorkspace, scopedAgents, workspaceErrorText } from '../workspace-text'
import { showRefusal } from '../scroll-ends'
import { useShortWindow } from '../short-window'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import WorkspaceSelect from './WorkspaceSelect.vue'

const props = defineProps<{ system?: SystemRow; host?: HostRow }>()
const emit = defineEmits<{ cancel: []; moved: [to: string | null] }>()
const { t, te } = useI18n()
const name = computed(() => (props.system ? props.system.name : hostName(props.host!)))
const was = (props.system ? props.system.workspace : props.host!.own_workspace) ?? ''
const to = ref(rowById(was) ? was : '')
const busy = ref(false)
const error = ref<string | null>(null)
const problem = ref<string | null>(null)

/** Agents that see the item at one place and not at the other. Its hosts may be in other systems too, so they keep those. */
const only = (a: string, b: string) => scopedAgents().filter((x) => reaches(x.workspace!.id, [a]) && !reaches(x.workspace!.id, [b]))
const lose = computed<AgentView[]>(() => (to.value === was ? [] : only(was, to.value)))
const gain = computed<AgentView[]>(() => (to.value === was ? [] : only(to.value, was)))
/** What the move takes away has been in view before the button moves; in a small window all of the form has, as in HostMove.vue. */
const short = useShortWindow()
const decides = computed(() => short.value || lose.value.length > 0)
const names = (list: AgentView[]) => list.map((a) => agentInWorkspace(t, a)).join(', ')

async function save(): Promise<void> {
  if (busy.value) return
  problem.value = null
  if (to.value === was) {
    error.value = t('workspaces.move.same')
    return document.getElementById('workspace-move-to')?.focus()
  }
  busy.value = true
  try {
    if (props.system) await workspacesApi.setSystem(props.system.id, to.value || null)
    else await workspacesApi.setHost(props.host!.host_id, to.value || null)
    void reloadWorkspaces()
    emit('moved', to.value || null)
  } catch (e) {
    problem.value = workspaceErrorText(t, te, asApiError(e))
    void reloadWorkspaces()
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <ModalDialog labelledby="workspace-move-title" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <form class="modal-body" novalidate data-testid="workspace-move" @submit.prevent="save()">
      <div class="modal-head">
        <Icon name="workspace" />
        <h2 id="workspace-move-title">{{ t('workspaces.move.title', { name }) }}</h2>
      </div>
      <p class="field-hint" data-testid="workspace-move-now">{{ rowById(was) ? t('workspaces.move.now', { name: workspacePath(was) }) : t('workspaces.move.nowNone') }}{{ system?.hosts.length ? ` ${t('workspaces.move.hosts')}` : '' }}</p>
      <FormField id="workspace-move-to" :label="t('workspaces.move.to')" :error="error" error-testid="workspace-move-error">
        <template #default="{ describedby, invalid }">
          <WorkspaceSelect id="workspace-move-to" v-model="to" autofocus :none="t('workspaces.none')" :describedby="describedby" :invalid="invalid" testid="workspace-move-to" @change="error = null" />
        </template>
      </FormField>
      <div class="stack" aria-live="polite" data-testid="workspace-move-effect" :data-lose="lose.length" :data-gain="gain.length">
        <p v-if="lose.length" class="message" data-tone="warning"><Icon name="alert" /><span>{{ t('workspaces.move.lose', { agents: names(lose) }) }}</span></p>
        <p v-if="gain.length" class="message" data-tone="info"><Icon name="info" /><span>{{ t('workspaces.move.gain', { agents: names(gain) }) }}</span></p>
        <p v-if="to !== was && !lose.length && !gain.length" class="field-hint">{{ t('workspaces.move.noAgents') }}</p>
      </div>
      <p v-if="scope.shared" class="field-hint">{{ t('workspaces.manage.shared') }}</p>
      <p v-if="problem" class="message" data-tone="danger" role="alert" @vue:mounted="showRefusal" data-testid="workspace-move-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="workspace-move-cancel" @click="emit('cancel')">{{ t('workspaces.form.cancel') }}</button>
        <ApproveButton own :when="decides" type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="workspace-move-ok">{{ t('workspaces.move.ok') }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
