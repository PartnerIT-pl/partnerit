<script setup lang="ts">
// "New issue" and "Edit issue". Asked for is what an issue needs: what it is about and where it belongs; the kind and the
// priority have the usual answers already. A new issue keeps its text when the dialog is closed without saving, and the
// next "New issue" starts from it.
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type ApiError } from '../api'
import { issueErrorText, priorityMark, priorityWord, typeWord } from '../issue-text'
import { issues, NO_FILTER, selectIssue, targetKey, targetOf, tookChange, type IssueDraft } from '../issues'
import { ISSUE_TYPES, issuesApi, TITLE_MAX, type IssueChange, type IssueDetail } from '../issues-api'
import { mergeCount, merges } from '../host-merge'
import { everyHost, kb } from '../kb'
import { notify } from '../notify'
import { showIssue } from '../panels'
import { hostName } from '../registry'
import { systemInScope } from '../workspace-scope'
import { showRefusal } from '../scroll-ends'
import FormField from './ui/FormField.vue'
import { systemWords } from '../system-place'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ issue: IssueDetail | null; prefill: Partial<IssueDraft> }>()
const emit = defineEmits<{ done: [] }>()
const { t, te } = useI18n()
const form = ref<HTMLFormElement | null>(null)

const kept = props.issue ? null : issues.draft
const keptShown = ref(Boolean(kept))
const inScope = kb.systems.filter(systemInScope('issues'))
/** Where a new issue most likely belongs: the page it is opened from, the kept text, the filter, the only system. */
const likely = props.prefill.target ?? kept?.target ?? (issues.open && issues.filter.target ? issues.filter.target : inScope.length === 1 ? `system:${inScope[0]!.id}` : '')
const f = reactive<IssueDraft>(
  props.issue
    ? { target: targetKey(props.issue.target), host: props.issue.host?.host_id ?? '', title: props.issue.title, description: props.issue.description ?? '', type: props.issue.issue_type, priority: props.issue.priority, parent: '' }
    : {
        target: likely,
        host: props.prefill.host ?? (kept?.target === likely ? kept.host : ''),
        title: kept?.title ?? '',
        description: kept?.description ?? '',
        type: kept?.type ?? 'task',
        priority: kept?.priority ?? 2,
        parent: props.prefill.parent ?? '',
      },
)
const errors = reactive<Record<'target' | 'host' | 'title' | 'description', string | null>>({ target: null, host: null, title: null, description: null })
const problem = ref<string | null>(null)
const busy = ref(false)

const groups = computed(() => [...new Set(kb.systems.flatMap((s) => s.areas))].sort())
const hosts = computed(() => {
  const target = targetOf(f.target)
  const of = target?.kind === 'system' ? (kb.systems.find((s) => s.id === target.id)?.hosts ?? []) : target?.kind === 'group' ? kb.systems.filter((s) => target.id !== null && s.areas.includes(target.id)).flatMap((s) => s.hosts) : everyHost()
  return [...new Map(of.map((h) => [h.host_id, { id: h.host_id, label: hostName(h) }])).values()].sort((a, b) => a.label.localeCompare(b.label))
})
// The host chosen here was merged into another one: that one is chosen now.
watch(mergeCount, () => (f.host = merges.follow(f.host)))
const types = computed(() => [...new Set<string>([...ISSUE_TYPES, f.type])])
watch(
  () => f.target,
  () => {
    errors.target = null
    if (f.host && !hosts.value.some((h) => h.id === f.host)) f.host = ''
  },
)

function leave(): void {
  // The text of a new issue is kept; an edit starts from what is stored, so there is nothing to keep.
  if (!props.issue) issues.draft = f.title.trim() || f.description.trim() ? { ...f, parent: '' } : null
  emit('done')
}
function clearKept(): void {
  issues.draft = null
  Object.assign(f, { title: '', description: '', type: 'task', priority: 2 })
  keptShown.value = false
  void nextTick(() => document.getElementById('issue-form-title')?.focus())
}

function validate(): boolean {
  const title = f.title.trim()
  errors.target = f.target ? null : t('issues.form.targetRequired')
  errors.title = !title ? t('issues.form.titleRequired') : [...title].length > TITLE_MAX ? t('issues.form.titleLong', { max: TITLE_MAX }) : null
  errors.host = null
  errors.description = null
  return !errors.target && !errors.title
}
function refuse(e: ApiError): void {
  const text = issueErrorText(t, te, e)
  const field = String(e.data?.field ?? '')
  if (e.code === 'issue_host_not_in_system' || e.code === 'issue_unknown_host') errors.host = text
  else if (e.code === 'issue_unknown_system' || e.code === 'issue_unknown_group') errors.target = text
  else if ((e.code === 'issue_secret_refused' || e.code === 'issue_invalid') && (field === 'title' || field === 'description')) errors[field] = text
  else problem.value = text
}
async function focusError(): Promise<void> {
  await nextTick()
  form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
}

/** Only what the person changed is sent: an agent may have changed the rest meanwhile. */
function changes(of: IssueDetail): IssueChange {
  const out: IssueChange = {}
  if (f.title.trim() !== of.title) out.title = f.title.trim()
  if (f.description !== (of.description ?? '')) out.description = f.description
  if (f.type !== of.issue_type) out.issueType = f.type
  if (f.priority !== of.priority) out.priority = f.priority
  if (f.host !== merges.follow(of.host?.host_id ?? '')) out.host = f.host
  return out
}

async function save(): Promise<void> {
  if (busy.value) return
  problem.value = null
  if (!validate()) return focusError()
  busy.value = true
  try {
    if (props.issue) {
      const change = changes(props.issue)
      if (Object.keys(change).length) tookChange(await issuesApi.update(props.issue.target, props.issue.id, change))
      emit('done')
      return
    }
    const made = await issuesApi.create({
      target: targetOf(f.target)!,
      title: f.title.trim(),
      ...(f.description.trim() ? { description: f.description } : {}),
      issueType: f.type,
      priority: f.priority,
      ...(f.host ? { host: f.host } : {}),
      ...(f.parent ? { parent: f.parent } : {}),
    })
    issues.draft = null
    emit('done')
    if (issues.open) reveal(made)
    notify({ key: 'issue-made', tone: 'info', icon: 'check', title: t('issues.done.made', { id: made.id }), text: made.title, timeout: 10000, testid: 'toast-issue-made', action: issues.open ? undefined : { label: t('issues.done.show'), run: () => showIssue(made), testid: 'toast-issue-show' } })
  } catch (e) {
    refuse(asApiError(e))
    await focusError()
  } finally {
    busy.value = false
  }
}
/** The new issue stands beside the list the person was in; a filter that hides it is dropped, never the whole narrowing. */
function reveal(made: IssueDetail): void {
  const { target, host } = issues.filter
  issues.filter = { ...NO_FILTER, target: target === targetKey(made.target) ? target : '', host: host && host === made.host?.host_id ? host : '' }
  selectIssue(made)
  tookChange(made)
}
</script>

<template>
  <ModalDialog labelledby="issue-form-heading" @cancel="leave()" @dismissed="leave()">
    <form ref="form" class="modal-body" novalidate data-testid="issue-form" :data-edit="Boolean(issue) || undefined" @submit.prevent="save()">
      <div class="modal-head"><Icon name="issues" /><h2 id="issue-form-heading">{{ issue ? t('issues.form.editTitle', { id: issue.id }) : f.parent ? t('issues.form.insideTitle', { id: f.parent }) : t('issues.new') }}</h2></div>
      <ScrollArea :label="t('issues.form.fields')">
        <p v-if="keptShown" class="message" data-tone="info" data-testid="issue-form-kept"><Icon name="info" /><span>{{ t('issues.form.kept') }}</span><button type="button" class="btn btn-sm" data-testid="issue-form-clear" @click="clearKept()">{{ t('issues.form.clear') }}</button></p>
        <FormField id="issue-form-title" :label="t('issues.field.title')" :error="errors.title" error-testid="issue-form-title-error">
          <template #default="{ describedby, invalid }">
            <input id="issue-form-title" v-model="f.title" class="input" type="text" name="issue-title" autocomplete="off" autofocus :aria-describedby="describedby" :aria-invalid="invalid" data-testid="issue-form-title" @input="errors.title = null" />
          </template>
        </FormField>
        <FormField v-if="!issue && !f.parent" id="issue-form-target" :label="t('issues.form.target')" :error="errors.target" error-testid="issue-form-target-error">
          <template #default="{ describedby, invalid }">
            <span class="select-wrap">
              <select id="issue-form-target" v-model="f.target" class="input" name="issue-target" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="issue-form-target">
                <option value="" disabled>{{ t('issues.form.choose') }}</option>
                <option v-for="s in kb.systems" :key="s.id" :value="`system:${s.id}`">{{ systemWords(t, s) }}</option>
                <option v-for="g in groups" :key="g" :value="`group:${g}`">{{ t('issues.target.group', { name: g }) }}</option>
                <option value="general">{{ t('issues.target.general') }}</option>
              </select>
              <Icon name="chevronDown" />
            </span>
          </template>
        </FormField>
        <FormField id="issue-form-host" :label="t('issues.field.host')" optional :error="errors.host" error-testid="issue-form-host-error">
          <template #default="{ describedby, invalid }">
            <span class="select-wrap">
              <select id="issue-form-host" v-model="f.host" class="input" name="issue-host" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="issue-form-host" @change="errors.host = null">
                <option value="">{{ t('issues.form.noHost') }}</option>
                <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.label }}</option>
              </select>
              <Icon name="chevronDown" />
            </span>
          </template>
        </FormField>
        <FormField id="issue-form-description" :label="t('issues.field.description')" optional :hint="t('issues.form.descriptionHint')" :error="errors.description" error-testid="issue-form-description-error">
          <template #default="{ describedby, invalid }">
            <textarea id="issue-form-description" v-model="f.description" class="input" rows="6" name="issue-description" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="issue-form-description" @input="errors.description = null" />
          </template>
        </FormField>
        <FormField id="issue-form-type" :label="t('issues.field.type')">
          <template #default="{ describedby }">
            <span class="select-wrap">
              <select id="issue-form-type" v-model="f.type" class="input" name="issue-type" :aria-describedby="describedby" data-testid="issue-form-type">
                <option v-for="x in types" :key="x" :value="x">{{ typeWord(t, te, x) }}</option>
              </select>
              <Icon name="chevronDown" />
            </span>
          </template>
        </FormField>
        <FormField id="issue-form-priority" :label="t('issues.field.priority')">
          <template #default="{ describedby }">
            <span class="select-wrap">
              <select id="issue-form-priority" v-model.number="f.priority" class="input" name="issue-priority" :aria-describedby="describedby" data-testid="issue-form-priority">
                <option v-for="p in 5" :key="p" :value="p - 1">{{ `${priorityMark(p - 1)} · ${priorityWord(t, te, p - 1)}` }}</option>
              </select>
              <Icon name="chevronDown" />
            </span>
          </template>
        </FormField>
      </ScrollArea>
      <p v-if="problem" class="message" data-tone="danger" role="alert" @vue:mounted="showRefusal" data-testid="issue-form-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="issue-form-cancel" @click="leave()">{{ t('issues.cancel') }}</button>
        <button type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="issue-form-save">{{ issue ? t('issues.form.save') : t('issues.form.create') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
