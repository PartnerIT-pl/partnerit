<script setup lang="ts">
// How a web panel is reached, in a Connect dialog (ConnectDialog.vue for a recorded web entry, ConnectAddressDialog.vue for
// a typed address; web-ways.ts holds the logic). One radio group with the six ways, "Directly" first (forms/forms: up to
// about ten known options are radio buttons); only the chosen way's fields follow, so the common case stays one choice
// that is already made (progressive disclosure, P5). The fields ask only for what the core cannot know (P15): the port
// behind the tunnel defaults to the address's own, the binding (context, profile, project, subscription) to the one linked
// to the record the dialog is for, and the bindings this core has linked are offered as suggestions (a datalist; listing
// them contacts nothing). Each label is above its field, the hint between them, the error under it and tied to the field
// with aria-describedby (FormField.vue). Nothing here is a credential: the core uses the logins already on its computer.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { targetsApi, type TargetsView } from '../targets-api'
import { BINDING, urlPort, WAY_FIELDS, WEB_WAYS, type WayDraft, type WayField, type WebWay } from '../web-ways'
import FormField from './ui/FormField.vue'

const props = defineProps<{
  /** The panel's address: its port is the default behind a tunnel. */
  url: string
  errors: Partial<Record<WayField, string>>
  /** The record the dialog is for, when the core takes its linked binding for an empty one. */
  bound: string | null
  /** The core the panel is opened through: its linked bindings are suggested. */
  core: string | null
  /** The way is recorded in the knowledge base (AccessEntryDialog.vue): only what an entry holds is asked for, so neither the
   *  binding, which is the record's on each core, nor the panel as the SSH host sees it. */
  recording?: boolean
  /** The ways on offer; one alone is said, not asked. */
  ways?: readonly WebWay[]
}>()
const draft = defineModel<WayDraft>({ required: true })
const emit = defineEmits<{ edited: [field: WayField | 'way'] }>()
const { t } = useI18n()

const way = computed(() => draft.value.way)
const choices = computed(() => props.ways ?? WEB_WAYS)
const shows = (f: WayField) => way.value !== 'direct' && WAY_FIELDS[way.value].includes(f)
const binding = computed(() => (props.recording || way.value === 'direct' || way.value === 'ssh' ? null : BINDING[way.value]))
const port = computed(() => urlPort(props.url))

// The model reaches the parent and comes back only at the next render, so changes made in one tick (a self-test or a
// paste that fills several fields) are merged here instead of each one overwriting the one before.
let pending: WayDraft | null = null
function update(patch: Partial<WayDraft>): void {
  if (!pending) void nextTick(() => (pending = null))
  pending = { ...(pending ?? draft.value), ...patch }
  draft.value = pending
}
function set(field: WayField, value: string): void {
  update({ [field]: value })
  emit('edited', field)
}
function choose(w: WebWay): void {
  update({ way: w })
  emit('edited', 'way')
  requestAnimationFrame(reveal)
}

/** In a small window the fields of the way just chosen begin under the dialog's docked buttons, so nothing seemed to
 *  happen (job-c14i). The dialog scrolls until the first of them is in view, and no further than the start of the ways:
 *  the one chosen stays in view with the keyboard, and the arrow keys go on choosing. */
const root = ref<HTMLElement | null>(null)
function reveal(): void {
  const body = root.value?.closest<HTMLElement>('.modal-body')
  const first = root.value?.querySelector(':scope > .field, :scope > .field-row > .field')
  const row = body?.querySelector(':scope > .actions')
  if (!body || !first || !row || body.scrollHeight <= body.clientHeight) return
  const gap = parseFloat(getComputedStyle(root.value!).rowGap) || 0
  const hidden = first.getBoundingClientRect().bottom + gap - row.getBoundingClientRect().top
  const most = root.value!.getBoundingClientRect().top - body.getBoundingClientRect().top - gap
  if (hidden > 0 && most > 0) body.scrollTop += Math.min(hidden, most)
}

// ---- the bindings of the core, as suggestions

const view = ref<TargetsView | null>(null)
let asked: string | null | undefined
watch(
  () => [binding.value, props.core] as const,
  async ([b, core]) => {
    if (!b || asked === core) return
    asked = core
    try {
      view.value = await targetsApi.list(core, false)
    } catch {
      view.value = null
    }
  },
  { immediate: true },
)
/** The linked bindings of the chosen way: value and the record's label. */
const suggestions = computed(() => {
  const b = binding.value
  if (!b || !view.value) return []
  const seen = new Map<string, string>()
  for (const r of view.value.records) {
    if (b.provider === null ? r.kind !== 'cluster' : r.kind !== 'cloud_account' || r.provider !== b.provider) continue
    for (const w of r.ways) {
      const v = b.field === 'context' ? w.context : w.profile
      if (v && !seen.has(v)) seen.set(v, r.label)
    }
  }
  return [...seen].map(([value, label]) => ({ value, label }))
})

const id = (f: string) => `web-way-${f}`
const input = (f: WayField) => ({
  id: id(f),
  class: 'input',
  type: 'text',
  name: `web-way-${f}`,
  autocomplete: 'off',
  autocapitalize: 'none',
  spellcheck: false,
  value: draft.value[f],
  'data-testid': `web-way-${f}`,
  onInput: (e: Event) => set(f, (e.target as HTMLInputElement).value),
})
const bindingHint = computed(() => {
  const b = binding.value
  if (!b) return ''
  return props.bound ? t(`web.way.hint.${b.field}Bound`, { name: props.bound }) : t(`web.way.hint.${b.field}`)
})
const portHint = computed(() => (port.value ? t('web.way.hint.port', { port: port.value }) : t('web.way.hint.portNone')))
</script>

<template>
  <div ref="root" class="web-way" data-testid="web-way" :data-way="way">
    <p v-if="choices.length === 1" class="access-entry-fixed" data-testid="web-way-fixed"><span class="muted">{{ t('web.way.legend') }}</span> <strong>{{ t(`web.way.name.${way}`) }}</strong></p>
    <fieldset v-else class="choice-list web-way-choices">
      <legend>{{ t('web.way.legend') }}</legend>
      <label v-for="w in choices" :key="w" class="choice" data-testid="web-way-choice" :data-way="w">
        <input type="radio" name="web-way" :value="w" :checked="way === w" @change="choose(w)" />
        <span class="choice-text"><span>{{ t(`web.way.name.${w}`) }}</span></span>
      </label>
    </fieldset>

    <template v-if="way !== 'direct'">
      <p class="field-hint web-way-note" data-testid="web-way-note">{{ t(`web.way.note.${way}`) }}</p>

      <!-- Through an SSH host -->
      <template v-if="way === 'ssh'">
        <FormField :id="id('via')" :label="t('web.way.field.via')" :hint="t('web.way.hint.via')" :error="errors.via" error-testid="web-way-via-error">
          <template #default="{ describedby, invalid }"><input v-bind="input('via')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
        </FormField>
        <FormField v-if="!recording" :id="id('viaTo')" :label="t('web.way.field.viaTo')" optional :hint="t('web.way.hint.viaTo')" :error="errors.viaTo">
          <template #default="{ describedby, invalid }"><input v-bind="input('viaTo')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
        </FormField>
      </template>

      <!-- The binding of a cloud or a cluster, first: the rest is looked up in it. -->
      <FormField v-if="binding" :id="id(binding.field)" :label="t(`web.way.field.${binding.field}`)" :optional="Boolean(bound)" :hint="bindingHint" :error="errors[binding.field]" :error-testid="`web-way-${binding.field}-error`">
        <template #default="{ describedby, invalid }">
          <input v-bind="input(binding.field)" :list="suggestions.length ? id(`${binding.field}-list`) : undefined" :aria-describedby="describedby" :aria-invalid="invalid" />
          <datalist v-if="suggestions.length" :id="id(`${binding.field}-list`)">
            <option v-for="s in suggestions" :key="s.value" :value="s.value">{{ s.label }}</option>
          </datalist>
        </template>
      </FormField>

      <!-- Kubernetes: a service or a pod in a namespace -->
      <template v-if="way === 'kubernetes'">
        <fieldset class="choice-list web-way-object">
          <legend>{{ t('web.way.field.object') }}</legend>
          <label v-for="o in (['service', 'pod'] as const)" :key="o" class="choice" data-testid="web-way-object" :data-object="o">
            <input type="radio" name="web-way-object" :value="o" :checked="draft.object === o" @change="update({ object: o })" />
            <span class="choice-text"><span>{{ t(`web.way.object.${o}`) }}</span></span>
          </label>
        </fieldset>
        <div class="field-row">
          <FormField :id="id('namespace')" :label="t('web.way.field.namespace')" :error="errors.namespace" error-testid="web-way-namespace-error">
            <template #default="{ describedby, invalid }"><input v-bind="input('namespace')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
          </FormField>
          <FormField :id="id('name')" :label="t(draft.object === 'pod' ? 'web.way.field.pod' : 'web.way.field.service')" :error="errors.name" error-testid="web-way-name-error">
            <template #default="{ describedby, invalid }"><input v-bind="input('name')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
          </FormField>
        </div>
      </template>

      <!-- AWS Session Manager: an instance, or a host it reaches -->
      <template v-if="way === 'aws_ssm'">
        <FormField :id="id('instanceId')" :label="t('web.way.field.instanceId')" :hint="t('web.way.hint.instanceId')" :error="errors.instanceId" error-testid="web-way-instanceId-error">
          <template #default="{ describedby, invalid }"><input v-bind="input('instanceId')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
        </FormField>
        <FormField :id="id('remoteHost')" :label="t('web.way.field.remoteHost')" optional :hint="t('web.way.hint.remoteHost')" :error="errors.remoteHost">
          <template #default="{ describedby, invalid }"><input v-bind="input('remoteHost')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
        </FormField>
      </template>

      <!-- Google Cloud IAP: an instance in a zone -->
      <div v-if="way === 'gcp_iap'" class="field-row">
        <FormField :id="id('zone')" :label="t('web.way.field.zone')" :hint="t('web.way.hint.zone')" :error="errors.zone" error-testid="web-way-zone-error">
          <template #default="{ describedby, invalid }"><input v-bind="input('zone')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
        </FormField>
        <FormField :id="id('instance')" :label="t('web.way.field.instance')" :error="errors.instance" error-testid="web-way-instance-error">
          <template #default="{ describedby, invalid }"><input v-bind="input('instance')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
        </FormField>
      </div>

      <!-- Azure Bastion: the Bastion host, then the VM -->
      <template v-if="way === 'azure_bastion'">
        <div class="field-row">
          <FormField :id="id('bastionGroup')" :label="t('web.way.field.bastionGroup')" :error="errors.bastionGroup" error-testid="web-way-bastionGroup-error">
            <template #default="{ describedby, invalid }"><input v-bind="input('bastionGroup')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
          </FormField>
          <FormField :id="id('bastion')" :label="t('web.way.field.bastion')" :error="errors.bastion" error-testid="web-way-bastion-error">
            <template #default="{ describedby, invalid }"><input v-bind="input('bastion')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
          </FormField>
        </div>
        <div class="field-row">
          <FormField :id="id('vmGroup')" :label="t('web.way.field.vmGroup')" :optional="draft.vm.trim().startsWith('/subscriptions/')" :error="errors.vmGroup" error-testid="web-way-vmGroup-error">
            <template #default="{ describedby, invalid }"><input v-bind="input('vmGroup')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
          </FormField>
          <FormField :id="id('vm')" :label="t('web.way.field.vm')" :hint="t('web.way.hint.vm')" :error="errors.vm" error-testid="web-way-vm-error">
            <template #default="{ describedby, invalid }"><input v-bind="input('vm')" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
          </FormField>
        </div>
      </template>

      <FormField v-if="shows('port')" :id="id('port')" :label="t('web.way.field.port')" :optional="Boolean(port)" :hint="portHint" :error="errors.port" error-testid="web-way-port-error">
        <template #default="{ describedby, invalid }"><input v-bind="input('port')" inputmode="numeric" class="input connect-port" :aria-describedby="describedby" :aria-invalid="invalid" /></template>
      </FormField>
    </template>
  </div>
</template>
