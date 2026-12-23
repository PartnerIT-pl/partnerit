<script setup lang="ts">
// "Add system" and "Edit system" (job-7qhx.23): the name, the prefix of its issues and, when systems are grouped, its
// system groups (several, job-hzwk: TokenField.vue, with the groups other systems have as suggestions).
// A form in a native modal dialog (forms/forms, ui-components/dialog), the same fields and rules as in the question about
// a new host (HostSystemDialog.vue).
//
// Adding: the prefix is proposed from the name until the person writes their own. When systems with a similar name
// exist, nothing was created; the form names them and offers to add this one all the same.
// Editing: the prefix starts the identifiers of the system's issues. A changed one gives them new identifiers, and the form
// says so before it is saved. When the core cannot read the issues, the prefix is text with the reason, not a field that refuses.
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type ApiError } from '../api'
import { kbApi, type SystemEditInfo, type SystemHead, type SystemRow } from '../kb-api'
import { kbErrorText } from '../kb-text'
import { issues } from '../issues'
import { addSystem, areasProblem, knownAreas, AREA_RULE, MAX_AREAS, updateSystem, writeArea } from '../registry'
import { workspaceOfSystem } from '../system-place'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import TokenField from './ui/TokenField.vue'
import { chosen, hasWorkspaces } from '../workspace-scope'
import { placeInWorkspace } from '../workspace-text'
import WorkspaceSelect from './WorkspaceSelect.vue'

const props = defineProps<{ system: SystemRow | null }>()
const emit = defineEmits<{ cancel: []; /** `added`: it is new; `documentLater`: its document will be written later. */ saved: [system: SystemHead, added: boolean, documentLater: boolean, renamed?: number]; show: [id: string] }>()
const { t, te } = useI18n()
const form = ref<HTMLFormElement | null>(null)
const areaField = ref<InstanceType<typeof TokenField> | null>(null)
const f = reactive({ name: props.system?.name ?? '', prefix: props.system?.prefix ?? '', areas: [...(props.system?.areas ?? [])] })
const errors = reactive<Record<'name' | 'prefix' | 'area', string | null>>({ name: null, prefix: null, area: null })
const problem = ref<string | null>(null)
const similar = ref<SystemHead[]>([])
const busy = ref(false)
const ownPrefix = ref(false)
/** Where a new system goes; the Systems view's workspace filter proposes it. An existing one is moved from its page. */
const workspace = ref(chosen.kb.value?.id ?? '')
const info = ref<SystemEditInfo | null>(null)
const prefixFixed = computed(() => Boolean(props.system && info.value && !info.value.prefix_editable))

onMounted(async () => {
  if (!props.system) return
  // Without the answer the prefix stays a field, and the core refuses a change it cannot make.
  info.value = await kbApi.systemEditInfo(props.system.id).catch(() => null)
})

/** The issues that a changed prefix renames: the old prefix and the new one. */
const renames = computed(() => {
  const [from, to] = [info.value?.issues_prefix, f.prefix.trim()]
  return info.value?.issues_follow && from && from !== to && /^[a-z][a-z0-9]{1,11}$/.test(to) ? { from, to } : null
})
const issueCount = computed(() => issues.databases.find((d) => d.db.target.kind === 'system' && d.db.target.id === props.system?.id)?.counts.total ?? 0)

const proposed = (name: string) =>
  name
    .normalize('NFD')
    .toLowerCase()
    .replace(/ł/g, 'l')
    .replace(/[^a-z0-9]+/g, '')
    .replace(/^[0-9]+/, '')
    .slice(0, 12)
function onName(): void {
  errors.name = null
  similar.value = []
  if (!props.system && !ownPrefix.value) {
    f.prefix = proposed(f.name)
    errors.prefix = null
  }
}

/** The rules of the registry (partnerit-systems), checked here so that the person hears about them first. */
function validate(): boolean {
  const name = f.name.trim()
  errors.name = !name ? t('registry.dialog.error.nameRequired') : [...name].length > 100 ? t('registry.dialog.error.nameLong') : null
  errors.prefix = prefixFixed.value || /^[a-z][a-z0-9]{1,11}$/.test(f.prefix.trim()) ? null : t('registry.dialog.error.prefix')
  errors.area = areaError()
  return !errors.name && !errors.prefix && !errors.area
}

/** The error of the system groups; checked again on every change, so a marked group is explained at once. */
function areaError(): string | null {
  const problem = areasProblem(f.areas)
  return problem && t(`registry.dialog.error.${problem}`, { max: MAX_AREAS })
}
watch(() => [...f.areas], () => (errors.area = areaError()))

function refuse(e: ApiError): void {
  const field = typeof e.data?.field === 'string' ? e.data.field : ''
  const secret = typeof e.data?.detail === 'string' && e.data.detail.includes('secret')
  if (e.code === 'registry_prefix_taken') errors.prefix = t('registry.dialog.error.prefixTaken', { prefix: f.prefix.trim() })
  else if (e.code === 'system_prefix_fixed' || e.code === 'registry_prefix_reserved') errors.prefix = kbErrorText(t, te, e)
  else if (e.code === 'registry_invalid' && field === 'prefix') errors.prefix = t('registry.dialog.error.prefix')
  else if (e.code === 'registry_invalid' && field.startsWith('area')) errors.area = t(field === 'areas' ? 'registry.dialog.error.areasMany' : 'registry.dialog.error.area', { max: MAX_AREAS })
  else if (e.code === 'registry_invalid') errors.name = t(secret ? 'registry.dialog.error.nameSecret' : 'registry.dialog.error.nameRefused')
  else problem.value = kbErrorText(t, te, e)
}

async function focusError(): Promise<void> {
  await nextTick()
  form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
}

async function save(another = false): Promise<void> {
  if (busy.value) return
  problem.value = null
  areaField.value?.commit()
  if (!validate()) return focusError()
  busy.value = true
  const [name, prefix, areas] = [f.name.trim(), f.prefix.trim(), [...f.areas]]
  try {
    if (props.system) {
      const done = await updateSystem({ system: props.system.id, name, areas, ...(prefixFixed.value ? {} : { prefix }) })
      emit('saved', done.system, false, Boolean(done.document_error), done.issues_renamed ?? 0)
      return
    }
    const done = await addSystem(name, prefix, areas, another)
    if (done.state === 'added') {
      await placeInWorkspace(t, te, { system: done.system.id }, done.system.name, workspace.value)
      emit('saved', done.system, true, Boolean(done.document_error))
      return
    }
    similar.value = done.systems
    await nextTick()
    form.value?.querySelector<HTMLElement>('[data-testid=system-form-similar]')?.focus()
  } catch (e) {
    refuse(asApiError(e))
    await focusError()
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <ModalDialog labelledby="system-form-title" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <form ref="form" class="modal-body" novalidate data-testid="system-form" :data-edit="Boolean(system) || undefined" @submit.prevent="save()">
      <div class="modal-head">
        <Icon name="layers" />
        <h2 id="system-form-title">{{ system ? t('kb.system.editTitle', { name: system.name }) : t('kb.add.system') }}</h2>
      </div>
      <FormField id="system-form-name" :label="t('registry.dialog.field.name')" :hint="t('registry.dialog.field.nameHint')" :error="errors.name" error-testid="system-form-name-error">
        <template #default="{ describedby, invalid }">
          <input id="system-form-name" v-model="f.name" class="input" type="text" name="system-name" autocomplete="off" autofocus :aria-describedby="describedby" :aria-invalid="invalid" data-testid="system-form-name" @input="onName()" />
        </template>
      </FormField>
      <div v-if="prefixFixed" class="field" data-testid="system-form-prefix-fixed" :data-reason="info?.prefix_reason">
        <p class="field-label">{{ t('registry.dialog.field.prefix') }}</p>
        <p class="field-fixed"><code>{{ f.prefix }}</code></p>
        <p class="field-note">{{ t('kb.system.prefixUnknown') }}</p>
      </div>
      <FormField v-else id="system-form-prefix" :label="t('registry.dialog.field.prefix')" :hint="t('registry.dialog.field.prefixHint')" :error="errors.prefix" error-testid="system-form-prefix-error">
        <template #default="{ describedby, invalid }">
          <input id="system-form-prefix" v-model="f.prefix" class="input host-prefix" type="text" name="system-prefix" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="system-form-prefix" @input="(ownPrefix = true), (errors.prefix = null)" />
        </template>
      </FormField>
      <p v-if="renames" class="message" data-tone="info" role="status" data-testid="system-form-renames"><Icon name="info" /><span>{{ issueCount ? t('kb.system.renamesCount', { n: issueCount, ...renames }) : t('kb.system.renames', renames) }}</span></p>
      <FormField id="system-form-area" :label="t('registry.dialog.field.area')" optional :hint="t('registry.dialog.field.areaHint')" :error="errors.area" error-testid="system-form-area-error">
        <template #default="{ describedby, invalid }">
          <TokenField id="system-form-area" ref="areaField" v-model="f.areas" :label="t('registry.dialog.field.area')" :suggestions="knownAreas()" :rule="AREA_RULE" :max="MAX_AREAS" :normalize="writeArea" name="system-area" :describedby="describedby" :invalid="invalid" testid="system-form-area" />
        </template>
      </FormField>
      <FormField v-if="!system && hasWorkspaces()" id="system-form-workspace" :label="t('workspaces.one')" :hint="t('workspaces.form.where')">
        <template #default="{ describedby }">
          <WorkspaceSelect id="system-form-workspace" v-model="workspace" :none="t('workspaces.none')" :describedby="describedby" testid="system-form-workspace" />
        </template>
      </FormField>
      <div v-if="similar.length" class="message" data-tone="warning" role="alert" tabindex="-1" data-testid="system-form-similar">
        <Icon name="alert" />
        <div class="stack">
          <p>{{ t('kb.system.similar') }}</p>
          <ul class="kb-similar">
            <li v-for="s in similar" :key="s.id"><button type="button" class="btn-link" data-testid="system-form-similar-show" @click="emit('show', s.id)">{{ s.name }}</button> <code class="kb-item-tag">{{ s.prefix }}</code><span v-if="workspaceOfSystem(t, s.id)" class="muted">{{ ' ' }}{{ workspaceOfSystem(t, s.id) }}</span></li>
          </ul>
        </div>
      </div>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="system-form-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="system-form-cancel" @click="emit('cancel')">{{ t('registry.dialog.cancel') }}</button>
        <button v-if="similar.length" type="button" class="btn" :aria-disabled="busy" data-testid="system-form-another" @click="save(true)">{{ t('kb.system.another') }}</button>
        <button v-else type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="system-form-save">{{ system ? t('kb.system.save') : t('kb.add.system') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
