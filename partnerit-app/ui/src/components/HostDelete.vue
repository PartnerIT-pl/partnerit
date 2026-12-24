<script setup lang="ts">
// The question before a host is deleted for good (job-7qhx.23; ui-components/dialog, the same shape as
// SystemDeleteConfirm.vue). The core says first what would go and what stops it (`registry_host_delete_info`): the host's
// systems, notes, facts, ways in and the issues tied to it, which stay. While this core has an open session to the
// host nothing can be deleted: the question then names the sessions and what to do, and offers no field.
// The person confirms by typing the name. The destructive button is aria-disabled until the name matches; pressing it
// before that says what is missing next to the field. Escape and Cancel change nothing.
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { kbApi, type HostDeleted, type HostDeleteInfo, type HostRow } from '../kb-api'
import { kbErrorText } from '../kb-text'
import { deleteHost, hostName } from '../registry'
import { app, isStandalone } from '../state'
import { deletesForAll } from '../system-delete'
import { openSide } from '../panels'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ host: HostRow }>()
const emit = defineEmits<{ cancel: []; deleted: [result: HostDeleted, name: string] }>()
const { t, te } = useI18n()
const info = ref<HostDeleteInfo | null>(null)
const typed = ref('')
const busy = ref(false)
const nameError = ref<string | null>(null)
const problem = ref<string | null>(null)
const field = ref<HTMLInputElement | null>(null)
const cancelButton = ref<HTMLButtonElement | null>(null)
const shown = hostName(props.host)
const name = computed(() => info.value?.confirm_name ?? '')
const matches = computed(() => Boolean(name.value) && typed.value.trim() === name.value)
/** On the server the entry goes for everyone only when the person created it or has the role for it. */
const othersMay = computed(() => !isStandalone() && !deletesForAll(app.state?.account))
const sessions = computed(() => info.value?.sessions ?? [])

async function load(): Promise<void> {
  try {
    info.value = await kbApi.hostDeleteInfo(props.host.host_id)
  } catch (e) {
    problem.value = kbErrorText(t, te, asApiError(e))
  }
  await nextTick()
  ;(field.value ?? cancelButton.value)?.focus()
}
onMounted(() => void load())

function cancel(): void {
  if (!busy.value) emit('cancel')
}

async function remove(): Promise<void> {
  if (busy.value || !info.value || sessions.value.length) return
  problem.value = null
  if (!matches.value) {
    nameError.value = t('kb.hostDelete.notYet', { name: name.value })
    field.value?.focus()
    return
  }
  busy.value = true
  try {
    emit('deleted', await deleteHost(props.host.host_id, typed.value.trim()), shown)
  } catch (e) {
    const err = asApiError(e)
    busy.value = false
    if (err.code === 'host_name_mismatch') nameError.value = kbErrorText(t, te, err)
    else if (err.code === 'host_session_open') await load()
    else problem.value = kbErrorText(t, te, err)
    await nextTick()
    field.value?.focus()
  }
}

function toSessions(): void {
  emit('cancel')
  openSide('sessions')
}
</script>

<template>
  <ModalDialog labelledby="host-delete-title" describedby="host-delete-final host-delete-text" @cancel="cancel" @dismissed="cancel">
    <form class="modal-body system-delete" novalidate data-testid="host-delete" :data-host="host.host_id" :data-ready="matches" @submit.prevent="remove">
      <div class="modal-head">
        <Icon name="trash" />
        <h2 id="host-delete-title">{{ t('kb.hostDelete.title', { name: shown }) }}</h2>
      </div>
      <ScrollArea :label="t('kb.hostDelete.scroll')">
        <p v-if="!sessions.length" id="host-delete-final" class="message" data-tone="warning" data-testid="host-delete-final"><Icon name="alert" /><span>{{ t('kb.hostDelete.final') }}</span></p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="host-delete-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <LoadingState v-if="!info && !problem" :label="t('common.loading')" />
        <div v-else-if="sessions.length" id="host-delete-text" class="message" data-tone="warning" role="alert" data-testid="host-delete-sessions">
          <Icon name="alert" />
          <div class="stack">
            <p>{{ t('kb.hostDelete.sessions') }}</p>
            <ul class="kb-similar"><li v-for="s in sessions" :key="`${s.kind}:${s.name}`"><code>{{ s.name }}</code></li></ul>
          </div>
        </div>
        <div v-else-if="info" id="host-delete-text" class="stack">
          <p>{{ t(isStandalone() ? 'kb.delete.hostLeadLocal' : 'kb.delete.hostLeadServer') }}</p>
          <ul class="system-delete-list" data-testid="host-delete-list">
            <li data-testid="host-delete-knowledge"><Icon name="book" /><span>{{ t('kb.hostDelete.knowledge', { facts: info.facts, notes: info.notes, ways: info.ways_in }) }}</span></li>
            <li v-if="info.systems.length"><Icon name="layers" /><span>{{ t('kb.hostDelete.systems', { systems: info.systems.map((s) => s.name).join(', ') }) }}</span></li>
            <li data-testid="host-delete-issues"><Icon name="list" /><span>{{ info.issues === null ? t('kb.hostDelete.issuesUnknown') : info.issues ? t('kb.hostDelete.issues', { n: info.issues }) : t('kb.hostDelete.noIssues') }}</span></li>
            <li v-if="othersMay" data-testid="host-delete-others"><Icon name="cloud" /><span>{{ t('kb.hostDelete.others') }}</span></li>
            <li><Icon name="key" /><span>{{ t('kb.hostDelete.stays') }}</span></li>
          </ul>
        </div>
      </ScrollArea>
      <FormField v-if="info && !sessions.length" id="host-delete-name" :label="t('kb.hostDelete.field', { name })" :hint="t('kb.delete.fieldHint')" :error="nameError" error-testid="host-delete-name-error">
        <template #default="{ describedby, invalid }">
          <input id="host-delete-name" ref="field" v-model="typed" class="input" type="text" name="confirm-name" autocomplete="off" autocapitalize="none" spellcheck="false" :disabled="busy" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="host-delete-name" @input="nameError = null" />
        </template>
      </FormField>
      <div class="actions">
        <button ref="cancelButton" type="button" class="btn" :disabled="busy" data-testid="host-delete-cancel" @click="cancel">{{ t('kb.delete.cancel') }}</button>
        <button v-if="sessions.length" type="button" class="btn" data-testid="host-delete-open-sessions" @click="toSessions()">{{ t('kb.hostDelete.openSessions') }}</button>
        <ApproveButton v-else-if="info" own type="submit" class="btn btn-danger" :aria-disabled="!matches || busy" data-testid="host-delete-ok"><Icon name="trash" />{{ t('kb.hostDelete.ok') }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
