<script setup lang="ts">
// "Add host" and "Edit host" (job-7qhx.23): a person writes a host down by its address, without connecting to it, or
// corrects what they wrote. A form in a native modal dialog (forms/forms, ui-components/dialog).
//
// Adding asks for the address and, when they help, for the name to show, the name the machine reports and the system. When
// the registry has a host that may be the same one, nothing was saved: the form names those hosts, with a way to each.
// Going on adds a second record; the core allows that only when the first connection can tell the two apart, so without
// a machine name of its own the form asks for one instead (`can_go_on`).
// Editing: once a connection has identified the host by its key, its address and machine name come from the machine, so
// they are shown as text with the reason; the name to show can always change. Its systems are changed on its page.
import { computed, nextTick, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type ApiError } from '../api'
import { kb, systemRow } from '../kb'
import type { HostAdded, HostRow, HostSimilar, HostUpdated } from '../kb-api'
import { kbErrorText, shortId } from '../kb-text'
import { addHost, hostName, updateHost } from '../registry'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import { chosen, hasWorkspaces, systemInScope } from '../workspace-scope'
import { placeInWorkspace } from '../workspace-text'
import WorkspaceSelect from './WorkspaceSelect.vue'

const props = defineProps<{ host: HostRow | null; systemId: string | null }>()
const emit = defineEmits<{ cancel: []; saved: [host: HostRow, added: boolean, documentLater: boolean]; show: [id: string] }>()
const { t, te } = useI18n()
const form = ref<HTMLFormElement | null>(null)

/** `[2001:db8::1]:22`, `web01.example.test:2222` or an address without a port. */
function split(at: string | null | undefined): [string, string] {
  const m = /^(.*):(\d{1,5})$/.exec(at ?? '')
  return m && (!m[1]!.includes(':') || m[1]!.startsWith('[')) ? [m[1]!, m[2]!] : [at ?? '', '']
}
const [address, port] = split(props.host?.address)
const f = reactive({ address, port: port || (props.host ? '' : '22'), name: props.host?.given_name ?? '', machine: props.host?.machine_name ?? '', system: props.systemId ?? '' })
/** Where a new host without a system goes; one in a system follows it. */
const workspace = ref(chosen.value?.id ?? '')
type Field = 'address' | 'port' | 'name' | 'machine'
const errors = reactive<Record<Field, string | null>>({ address: null, port: null, name: null, machine: null })
const problem = ref<string | null>(null)
const similar = ref<HostSimilar | null>(null)
const busy = ref(false)
/** The machine's own address and name: a connection has identified the host. */
const identified = computed(() => Boolean(props.host && !props.host.awaits_identity))

function changed(field: Field): void {
  errors[field] = null
  if (field !== 'name') similar.value = null
}

function validate(): boolean {
  const port = Number(f.port.trim())
  errors.address = identified.value || /^[^\s/@]+$/.test(f.address.trim()) ? null : t(f.address.trim() ? 'kb.host.error.address' : 'kb.host.error.addressNeeded')
  errors.port = identified.value || (f.port.trim() && Number.isInteger(port) && port >= 1 && port <= 65535) ? null : t('connect.entry.portInvalid')
  return !errors.address && !errors.port
}

function refuse(e: ApiError): void {
  const field = typeof e.data?.field === 'string' ? e.data.field : ''
  const secret = typeof e.data?.detail === 'string' && e.data.detail.includes('secret')
  if (e.code !== 'registry_invalid') problem.value = kbErrorText(t, te, e)
  else if (field === 'address') errors.address = t('kb.host.error.address')
  else if (field === 'machine name') errors.machine = t(secret ? 'kb.host.error.secret' : 'kb.host.error.machine')
  else errors.name = t(secret ? 'kb.host.error.secret' : 'kb.host.error.name')
}

async function focusError(): Promise<void> {
  await nextTick()
  form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
}

async function save(another = false): Promise<void> {
  if (busy.value) return
  problem.value = null
  if (!validate()) return focusError()
  busy.value = true
  const where = { address: f.address.trim(), port: Number(f.port.trim()) }
  try {
    const answer: HostAdded | HostUpdated = props.host
      ? await updateHost({ hostId: props.host.host_id, name: f.name.trim(), another, ...(identified.value ? {} : { ...where, machineName: f.machine.trim() }) })
      : await addHost({ ...where, name: f.name.trim() || null, machineName: f.machine.trim() || null, systemId: f.system || null, another })
    if (answer.state !== 'similar') {
      if (answer.state === 'added' && !answer.host.system_ids.length) await placeInWorkspace(t, te, { host: answer.host.host_id }, hostName(answer.host), workspace.value)
      emit('saved', answer.host, answer.state === 'added', Boolean(answer.document_error))
      return
    }
    similar.value = answer
    errors.machine = answer.can_go_on ? null : t('kb.host.error.machineNeeded')
    await nextTick()
    form.value?.querySelector<HTMLElement>(answer.can_go_on ? '[data-testid=host-form-similar]' : '[data-testid=host-form-machine]')?.focus()
  } catch (e) {
    refuse(asApiError(e))
    await focusError()
  } finally {
    busy.value = false
  }
}

const systemsOf = (h: HostRow) => h.system_ids.map((id) => systemRow(id)?.name ?? shortId(id)).join(', ')
</script>

<template>
  <ModalDialog labelledby="host-form-title" :describedby="host ? undefined : 'host-form-lead'" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <form ref="form" class="modal-body" novalidate data-testid="host-form" :data-edit="Boolean(host) || undefined" @submit.prevent="save()">
      <div class="modal-head">
        <Icon name="server" />
        <h2 id="host-form-title">{{ host ? t('kb.host.editTitle', { host: hostName(host) }) : t('kb.add.host') }}</h2>
      </div>
      <p v-if="!host" id="host-form-lead">{{ t('kb.host.lead') }}</p>
      <div v-if="identified && host" class="field" data-testid="host-form-identified">
        <p class="field-label">{{ t('registry.host.address') }}</p>
        <p class="field-fixed"><code>{{ host.address }}</code><template v-if="host.machine_name"> · {{ t('kb.host.reports', { name: host.machine_name }) }}</template></p>
        <p class="field-note">{{ t('kb.host.identified') }}</p>
      </div>
      <div v-else class="field-row">
        <FormField id="host-form-address" :label="t('registry.host.address')" :hint="t('kb.host.addressHint')" :error="errors.address" error-testid="host-form-address-error">
          <template #default="{ describedby, invalid }">
            <input id="host-form-address" v-model="f.address" class="input" type="text" name="address" autocomplete="off" autocapitalize="none" spellcheck="false" autofocus :aria-describedby="describedby" :aria-invalid="invalid" data-testid="host-form-address" @input="changed('address')" />
          </template>
        </FormField>
        <FormField id="host-form-port" :label="t('connect.field.port')" :hint="t('kb.host.portHint')" :error="errors.port" error-testid="host-form-port-error">
          <template #default="{ describedby, invalid }">
            <input id="host-form-port" v-model="f.port" class="input connect-port" type="text" inputmode="numeric" name="port" autocomplete="off" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="host-form-port" @input="changed('port')" />
          </template>
        </FormField>
      </div>
      <FormField id="host-form-name" :label="t('kb.host.field.name')" optional :hint="t(host ? 'kb.host.field.nameHintEdit' : 'kb.host.field.nameHint')" :error="errors.name" error-testid="host-form-name-error">
        <template #default="{ describedby, invalid }">
          <input id="host-form-name" v-model="f.name" class="input" type="text" name="host-name" autocomplete="off" :autofocus="identified" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="host-form-name" @input="changed('name')" />
        </template>
      </FormField>
      <FormField v-if="!identified" id="host-form-machine" :label="t('kb.host.field.machine')" :optional="!similar || similar.can_go_on" :hint="t('kb.host.field.machineHint')" :error="errors.machine" error-testid="host-form-machine-error">
        <template #default="{ describedby, invalid }">
          <input id="host-form-machine" v-model="f.machine" class="input" type="text" name="machine-name" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="host-form-machine" @input="changed('machine')" />
        </template>
      </FormField>
      <FormField v-if="!host && kb.systems.length" id="host-form-system" :label="t('registry.dialog.field.system')" optional>
        <template #default="{ describedby }">
          <span class="select-wrap">
            <select id="host-form-system" v-model="f.system" class="input" name="system" :aria-describedby="describedby" data-testid="host-form-system">
              <option value="">{{ t('kb.host.field.noSystem') }}</option>
              <option v-for="s in kb.systems" :key="s.id" :value="s.id">{{ t('registry.dialog.field.systemOption', { name: s.name, prefix: s.prefix }) }}</option>
            </select>
            <Icon name="chevronDown" />
          </span>
        </template>
      </FormField>
      <FormField v-if="!host && !f.system && hasWorkspaces()" id="host-form-workspace" :label="t('workspaces.one')" :hint="t('workspaces.form.where')">
        <template #default="{ describedby }">
          <WorkspaceSelect id="host-form-workspace" v-model="workspace" :none="t('workspaces.none')" :describedby="describedby" testid="host-form-workspace" />
        </template>
      </FormField>
      <div v-if="similar" class="message" data-tone="warning" role="alert" tabindex="-1" data-testid="host-form-similar" :data-reason="similar.reason" :data-can-go-on="similar.can_go_on">
        <Icon name="alert" />
        <div class="stack">
          <p>{{ t(similar.reason === 'address' ? 'kb.host.similarAddress' : 'kb.host.similar') }}</p>
          <ul class="kb-similar">
            <li v-for="h in similar.hosts" :key="h.host_id">
              <button type="button" class="btn-link" data-testid="host-form-similar-show" @click="emit('show', h.host_id)">{{ hostName(h) }}</button>
              <code v-if="h.address" class="kb-item-tag">{{ h.address }}</code>
              <span class="muted">{{ systemsOf(h) || t('kb.host.inNoSystem') }}</span>
            </li>
          </ul>
          <p>{{ t(similar.can_go_on ? 'kb.host.similarGoOn' : 'kb.host.similarName') }}</p>
        </div>
      </div>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="host-form-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="host-form-cancel" @click="emit('cancel')">{{ t('registry.dialog.cancel') }}</button>
        <button v-if="similar?.can_go_on" type="button" class="btn" :aria-disabled="busy" data-testid="host-form-another" @click="save(true)">{{ t(host ? 'kb.host.anotherEdit' : 'kb.host.another') }}</button>
        <button v-else type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="host-form-save">{{ host ? t('kb.host.save') : t('kb.add.host') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
