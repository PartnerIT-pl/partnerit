<script setup lang="ts">
// Closing an issue: the reason is what the next person or agent reads, so it is asked for. Nothing is lost: a closed issue
// can be opened again, so there is no warning.
import { nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { issueErrorText } from '../issue-text'
import { tookChange, type IssueRefOf } from '../issues'
import { issuesApi } from '../issues-api'
import { announce } from '../notify'
import { showRefusal } from '../scroll-ends'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ issue: IssueRefOf & { title: string } }>()
const emit = defineEmits<{ done: [] }>()
const { t, te } = useI18n()
const reason = ref('')
const error = ref<string | null>(null)
const problem = ref<string | null>(null)
const busy = ref(false)

async function save(): Promise<void> {
  if (busy.value) return
  problem.value = null
  error.value = reason.value.trim() ? null : t('issues.closing.required')
  if (error.value) {
    await nextTick()
    return document.getElementById('issue-close-reason')?.focus()
  }
  busy.value = true
  try {
    tookChange(await issuesApi.close(props.issue.target, props.issue.id, reason.value.trim()))
    announce(t('issues.done.closed'))
    emit('done')
  } catch (e) {
    problem.value = issueErrorText(t, te, asApiError(e))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <ModalDialog labelledby="issue-closing-title" describedby="issue-closing-what" @cancel="emit('done')" @dismissed="emit('done')">
    <form class="modal-body" novalidate data-testid="issue-closing" @submit.prevent="save()">
      <div class="modal-head"><Icon name="check" /><h2 id="issue-closing-title">{{ t('issues.closing.title', { id: issue.id }) }}</h2></div>
      <p id="issue-closing-what" class="issue-text-block">{{ issue.title }}</p>
      <FormField id="issue-close-reason" :label="t('issues.closing.reason')" :hint="t('issues.closing.hint')" :error="error" error-testid="issue-close-reason-error">
        <template #default="{ describedby, invalid }">
          <textarea id="issue-close-reason" v-model="reason" class="input" rows="3" name="issue-close-reason" autofocus :aria-describedby="describedby" :aria-invalid="invalid" data-testid="issue-close-reason-input" @input="error = null" @keydown.ctrl.enter.prevent="save()" />
        </template>
      </FormField>
      <p v-if="problem" class="message" data-tone="danger" role="alert" @vue:mounted="showRefusal" data-testid="issue-closing-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="issue-closing-cancel" @click="emit('done')">{{ t('issues.cancel') }}</button>
        <button type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="issue-closing-ok">{{ t('issues.closing.ok') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
