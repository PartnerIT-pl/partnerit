<script setup lang="ts">
// The question before a cluster or a cloud account is deleted from PartnerIT for good (job-iwj4.6), in the shape of
// HostDelete.vue: what goes and what stays, said by the core first (`registry_target_delete_info`), then the typed name. What
// matters most is said first: only PartnerIT's record goes, the cluster and its configuration file are not touched.
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { kbErrorText } from '../kb-text'
import { app, isStandalone } from '../state'
import { deletesForAll } from '../system-delete'
import { cloudName, deleteTarget, providerOf, textOf } from '../targets'
import { targetsApi, type TargetDeleted, type TargetDeleteInfo, type TargetRow } from '../targets-api'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ target: TargetRow }>()
const emit = defineEmits<{ cancel: []; deleted: [result: TargetDeleted, name: string] }>()
const { t, te } = useI18n()
const info = ref<TargetDeleteInfo | null>(null)
const typed = ref('')
const busy = ref(false)
const nameError = ref<string | null>(null)
const problem = ref<string | null>(null)
const field = ref<HTMLInputElement | null>(null)
const cancelButton = ref<HTMLButtonElement | null>(null)
/** What the texts call the record: a cluster, an account, a subscription or a project. */
const of = textOf(props.target)
/** On the server the entry goes for everyone only when the person created it or has the role for it. */
const othersMay = computed(() => !isStandalone() && !deletesForAll(app.state?.account))
const name = computed(() => info.value?.confirm_name ?? '')
const matches = computed(() => Boolean(name.value) && typed.value.trim() === name.value)

onMounted(async () => {
  try {
    info.value = await targetsApi.deleteInfo(props.target.record_id)
  } catch (e) {
    problem.value = kbErrorText(t, te, asApiError(e))
  }
  await nextTick()
  ;(field.value ?? cancelButton.value)?.focus()
})

function cancel(): void {
  if (!busy.value) emit('cancel')
}

async function remove(): Promise<void> {
  if (busy.value || !info.value) return
  problem.value = null
  if (!matches.value) {
    nameError.value = t('targets.delete.notYet', { name: name.value })
    field.value?.focus()
    return
  }
  busy.value = true
  try {
    emit('deleted', await deleteTarget(props.target.record_id, typed.value.trim()), props.target.label)
  } catch (e) {
    const err = asApiError(e)
    busy.value = false
    if (err.code === 'target_name_mismatch') nameError.value = kbErrorText(t, te, err)
    else problem.value = kbErrorText(t, te, err)
    await nextTick()
    field.value?.focus()
  }
}
</script>

<template>
  <ModalDialog labelledby="target-delete-title" describedby="target-delete-final target-delete-text" @cancel="cancel" @dismissed="cancel">
    <form class="modal-body system-delete" novalidate data-testid="target-delete" :data-record="target.record_id" :data-ready="matches" @submit.prevent="remove">
      <div class="modal-head">
        <Icon name="trash" />
        <h2 id="target-delete-title">{{ t('targets.delete.title', { name: target.label }) }}</h2>
      </div>
      <ScrollArea :label="t('targets.delete.scroll')">
        <p id="target-delete-final" class="message" data-tone="warning" data-testid="target-delete-final"><Icon name="alert" /><span>{{ t(`targets.delete.final.${of}`) }}</span></p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="target-delete-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <LoadingState v-if="!info && !problem" :label="t('common.loading')" />
        <div v-else-if="info" id="target-delete-text" class="stack">
          <p>{{ t(isStandalone() ? 'kb.delete.hostLeadLocal' : 'kb.delete.hostLeadServer') }}</p>
          <ul class="system-delete-list" data-testid="target-delete-list">
            <li><Icon name="book" /><span>{{ t('kb.hostDelete.knowledge', { facts: info.facts, notes: info.notes, ways: info.ways }) }}</span></li>
            <li v-if="info.systems.length"><Icon name="layers" /><span>{{ t('kb.hostDelete.systems', { systems: info.systems.map((s) => s.name).join(', ') }) }}</span></li>
            <li><Icon name="list" /><span>{{ info.issues === null ? t('targets.delete.issuesUnknown') : info.issues ? t('targets.delete.issues', { n: info.issues }) : t('targets.delete.noIssues') }}</span></li>
            <li v-if="othersMay" data-testid="target-delete-others"><Icon name="cloud" /><span>{{ t('kb.hostDelete.others') }}</span></li>
            <li data-testid="target-delete-stays"><Icon :name="target.kind === 'cluster' ? 'cluster' : 'cloud'" /><span>{{ t(`targets.delete.stays.${of}`, { cloud: cloudName(t, providerOf(target)) }) }}</span></li>
          </ul>
        </div>
      </ScrollArea>
      <FormField v-if="info" id="target-delete-name" :label="t('targets.delete.field', { name })" :hint="t('kb.delete.fieldHint')" :error="nameError" error-testid="target-delete-name-error">
        <template #default="{ describedby, invalid }">
          <input id="target-delete-name" ref="field" v-model="typed" class="input" type="text" name="confirm-name" autocomplete="off" autocapitalize="none" spellcheck="false" :disabled="busy" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="target-delete-name" @input="nameError = null" />
        </template>
      </FormField>
      <div class="actions">
        <button ref="cancelButton" type="button" class="btn" :disabled="busy" data-testid="target-delete-cancel" @click="cancel">{{ t('kb.delete.cancel') }}</button>
        <ApproveButton v-if="info" own type="submit" class="btn btn-danger" :aria-disabled="!matches || busy" data-testid="target-delete-ok"><Icon name="trash" />{{ t(`targets.delete.ok.${of}`) }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
