<script setup lang="ts">
// The access-entry dialog (design `direct-connect.md` 3.1 and 15): the person records or corrects one way into a host:
// the protocol (radios: six choices), the address (empty: the host's own), the port, the VNC display, a panel's URL
// and product, the person's own label, the account name, the RDP domain, VNC through SSH, a serial port of a core's computer with its line. A blocking form in a native
// modal dialog (ui-components/dialog, forms/forms; errors after the person commits a field or sends the form,
// forms/validate-input-after-interaction). There is no password field: the dialog says that no password goes here,
// and the core refuses a value that looks like a secret (`kb_access_secret`). What is saved becomes the person's own
// facts (`kb_access_set`); a retired entry that is edited comes back.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { accessApi, checkCores, connectUi, DEFAULT_PORT, hostPart, isConsole, loadWays, openConnect, PROTOCOLS, type AccessEntry, type EntryFields, type Protocol } from '../access'
import { coreOfInstance, coreWords, protocolName } from '../access-text'
import { asApiError, shownCore } from '../api'
import { coreLabel } from '../cores'
import { lineText, serialDraft, validBaud } from '../serial-line'
import ConnectCoreField from './ConnectCoreField.vue'
import SerialFields from './SerialFields.vue'
import { hostRow } from '../kb'
import { kbErrorText } from '../kb-text'
import { announce } from '../notify'
import { hostName } from '../registry'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ hostId: string; protocol: Protocol | null; edit: AccessEntry | null; back?: boolean }>()
const { t, te } = useI18n()
const core = shownCore()
const host = computed(() => hostRow(props.hostId))
const name = computed(() => (host.value ? hostName(host.value) : props.hostId.slice(0, 8)))
const own = computed(() => hostPart(host.value?.address))
const editing = props.edit !== null

const protocol = ref<Protocol>((props.edit?.protocol as Protocol) ?? props.protocol ?? 'ssh')
const f = ref({
  address: props.edit?.address ?? '',
  port: props.edit?.port != null ? String(props.edit.port) : '',
  display: props.edit?.display != null ? String(props.edit.display) : '',
  url: props.edit?.url ?? '',
  product: props.edit?.product ?? '',
  label: props.edit?.label ?? '',
  account: props.edit?.account ?? '',
  domain: props.edit?.domain ?? '',
  via: props.edit?.via ?? '',
})
/** A serial port belongs to one core's computer: chosen for a new way in, settled by the record for an old one. Undefined while
 *  this window is not linked to the recorded core. */
const portCores = checkCores(core).map((row) => ({ id: row.id as string | null, label: coreLabel(t, row) }))
const recordedCore = props.edit?.protocol === 'serial' && props.edit.core ? props.edit.core : null
const recordedRow = recordedCore ? coreOfInstance(recordedCore) : undefined
const portCore = ref<string | null | undefined>(recordedCore ? portCores.find((c) => c.id === recordedRow?.id)?.id : core)
/** That core as the record names it (the list of its ports says it). */
const coreName = ref<string | null>(recordedCore)
const serial = ref(serialDraft(props.edit?.serial_port, props.edit?.line))
function toCore(id: string | null): void {
  portCore.value = id
  coreName.value = null
  serial.value = { ...serial.value, port: '' }
}
const errors = ref<Record<string, string | null>>({})
const problem = ref<string | null>(null)
const busy = ref(false)

const int = (v: string, min: number, max: number): number | null => {
  const s = v.trim()
  if (!s) return null
  const n = Number(s)
  return Number.isInteger(n) && n >= min && n <= max ? n : NaN
}

/**
 * What an empty port is recorded as: the protocol's own port, as the hint says. Nothing when a VNC display stands for
 * it, or when an entry that never had a port is edited (it stays as it was).
 */
function emptyPort(p: Exclude<Protocol, 'web' | 'serial'>, display: number | null): number | undefined {
  if ((p === 'vnc' && display !== null) || (editing && props.edit?.port == null)) return undefined
  return DEFAULT_PORT[p]
}

/** Checks the fields the person committed, or all of them on Save; returns the fields to send. */
function validate(all: boolean, only?: string): EntryFields | null {
  const e: Record<string, string | null> = { ...errors.value }
  const want = (k: string) => all || only === k
  const p = protocol.value
  const port = int(f.value.port, 1, 65535)
  const display = int(f.value.display, 0, 99)
  if (want('port')) e.port = Number.isNaN(port) ? t('connect.entry.portInvalid') : null
  if (want('display')) e.display = Number.isNaN(display) ? t('connect.entry.displayInvalid') : null
  if (want('url')) e.url = p === 'web' && f.value.url.trim() && !/^https?:\/\/[^\s/]+/i.test(f.value.url.trim()) ? t('connect.entry.urlInvalid') : null
  if (want('via')) e.via = p === 'vnc' && f.value.via.trim() && !/^[^@\s]+@[^\s:]+(:\d+)?$/.test(f.value.via.trim()) ? t('connect.entry.viaInvalid') : null
  if (all && p === 'web' && !f.value.url.trim()) e.url = t('connect.entry.urlNeeded')
  if (want('address')) e.address = all && p !== 'web' && p !== 'serial' && !editing && !own.value && !f.value.address.trim() ? t('connect.entry.addressNeeded') : null
  if (all) e.serialPort = p === 'serial' && !serial.value.port ? t('console.serial.portNeeded') : null
  if (all) e.baud = p === 'serial' && !validBaud(serial.value.baud) ? t('console.serial.speedInvalid') : null
  // A field of another protocol, not shown now, holds nothing back.
  if (p === 'web' || p === 'serial') e.port = e.address = null
  if (p !== 'vnc') e.display = e.via = null
  if (p !== 'web') e.url = null
  errors.value = e
  if (Object.values(e).some(Boolean)) return null
  const text = (v: string) => v.trim() || undefined
  const out: EntryFields = { label: text(f.value.label) }
  if (p === 'web') Object.assign(out, { url: text(f.value.url), product: text(f.value.product) })
  else if (p === 'serial') Object.assign(out, { core: coreName.value ?? undefined, serialPort: serial.value.port, line: lineText(serial.value), account: text(f.value.account) })
  else {
    Object.assign(out, { address: text(f.value.address), port: port ?? emptyPort(p, display), account: text(f.value.account) })
    if (p === 'vnc') Object.assign(out, { display: display ?? undefined, via: text(f.value.via) })
    if (p === 'rdp') Object.assign(out, { domain: text(f.value.domain) })
  }
  for (const k of Object.keys(out) as (keyof EntryFields)[]) if (out[k] === undefined) delete out[k]
  return out
}

async function save(): Promise<void> {
  if (busy.value) return
  problem.value = null
  const fields = validate(true)
  if (!fields) {
    // The keyboard goes to the first field with an error, where its message is read.
    requestAnimationFrame(() => document.querySelector<HTMLElement>('.access-entry-dialog [aria-invalid=true]')?.focus())
    return
  }
  busy.value = true
  try {
    const saved = await accessApi.set(props.hostId, protocol.value, props.edit?.id ?? null, fields, core)
    await loadWays(props.hostId, core)
    announce(t(editing ? 'connect.entry.saved' : 'connect.entry.added', { protocol: protocolName(t, saved.protocol), host: name.value }))
    leave(`${saved.protocol}:${saved.id}`)
  } catch (e) {
    const err = asApiError(e)
    problem.value = kbErrorText(t, te, err)
  } finally {
    busy.value = false
  }
}

/** Opened from the connection dialog, it goes back there: after saving with the new way in chosen. */
function leave(entry: string | null): void {
  connectUi.entry = null
  if (props.back) openConnect(props.hostId, entry)
}
const close = () => leave(null)
const blur = (k: string) => validate(false, k)
</script>

<template>
  <ModalDialog labelledby="access-entry-title" describedby="access-entry-secret" @cancel="close()" @dismissed="close()">
    <form class="modal-body access-entry-dialog" data-testid="access-entry-dialog" :data-protocol="protocol" :data-edit="editing || undefined" novalidate @submit.prevent="save()">
      <div class="modal-head">
        <Icon :name="editing ? 'sliders' : 'plus'" />
        <h2 id="access-entry-title">{{ editing ? t('connect.entry.editTitle', { host: name }) : t('connect.entry.addTitle', { host: name }) }}</h2>
      </div>
      <p id="access-entry-secret" class="message" data-tone="info"><Icon name="key" /><span>{{ t('connect.entry.noSecret') }}</span></p>

      <fieldset v-if="!editing" class="choice-list access-entry-protocols">
        <legend>{{ t('connect.entry.protocol') }}</legend>
        <label v-for="p in PROTOCOLS" :key="p" class="choice" data-testid="access-entry-protocol" :data-protocol="p">
          <input v-model="protocol" type="radio" name="access-protocol" :value="p" :autofocus="protocol === p" />
          <span class="choice-text"><span>{{ protocolName(t, p) }}</span></span>
        </label>
      </fieldset>
      <p v-else class="access-entry-fixed"><span class="muted">{{ t('connect.entry.protocol') }}</span> <strong>{{ protocolName(t, protocol) }}</strong></p>

      <template v-if="protocol === 'serial'">
        <p v-if="recordedCore" class="access-entry-fixed" data-testid="access-entry-core"><span class="muted">{{ t('console.serial.core') }}</span> <strong>{{ coreWords(t, recordedCore) }}</strong></p>
        <ConnectCoreField v-else id="access-core" :model-value="portCore ?? null" :choices="portCores" :label="t('console.serial.core')" :hint="t('console.serial.coreHint')" @update:model-value="toCore" />
        <SerialFields v-model="serial" :core="portCore" :errors="{ port: errors.serialPort ?? undefined, baud: errors.baud ?? undefined }" @listed="(c) => (coreName ??= c)" @edited="(k) => (errors[k === 'port' ? 'serialPort' : 'baud'] = null)" />
      </template>
      <div class="field-row">
        <template v-if="protocol === 'web'">
          <FormField id="access-url" :label="t('connect.field.url')" :hint="t('connect.entry.urlHint')" :error="errors.url">
            <template #default="{ describedby, invalid }">
              <input class="input" id="access-url" v-model="f.url" type="url" name="url" required autocomplete="off" spellcheck="false" placeholder="https://" :aria-describedby="describedby" :aria-invalid="invalid" :autofocus="editing" data-testid="access-entry-url" @blur="blur('url')" />
            </template>
          </FormField>
          <FormField id="access-product" :label="t('connect.field.product')" optional :hint="t('connect.entry.productHint')">
            <template #default="{ describedby }">
              <input class="input" id="access-product" v-model="f.product" type="text" name="product" autocomplete="off" :aria-describedby="describedby" data-testid="access-entry-product" />
            </template>
          </FormField>
        </template>
        <template v-else-if="protocol !== 'serial'">
          <FormField id="access-address" :label="t('connect.field.address')" :optional="Boolean(own) || editing" :hint="own ? t('connect.entry.addressHint', { address: own }) : t('connect.entry.addressHintNone')" :error="errors.address">
            <template #default="{ describedby, invalid }">
              <input class="input" id="access-address" v-model="f.address" type="text" name="address" autocomplete="off" autocapitalize="none" spellcheck="false" :required="!own && !editing" :aria-describedby="describedby" :aria-invalid="invalid" :autofocus="editing" data-testid="access-entry-address" @input="errors.address = null" />
            </template>
          </FormField>
          <FormField id="access-port" :label="t('connect.field.port')" optional :hint="t('connect.field.portEmpty', { port: DEFAULT_PORT[protocol] })" :error="errors.port">
            <template #default="{ describedby, invalid }">
              <input id="access-port" v-model="f.port" type="text" inputmode="numeric" name="port" autocomplete="off" class="input connect-port" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="access-entry-port" @blur="blur('port')" />
            </template>
          </FormField>
          <FormField v-if="protocol === 'vnc'" id="access-display" :label="t('connect.field.display')" optional :hint="t('connect.entry.displayHint')" :error="errors.display">
            <template #default="{ describedby, invalid }">
              <input id="access-display" v-model="f.display" type="text" inputmode="numeric" name="display" autocomplete="off" class="input connect-port" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="access-entry-display" @blur="blur('display')" />
            </template>
          </FormField>
        </template>
        <FormField v-if="protocol !== 'web'" id="access-account" :label="t('connect.field.account')" optional :hint="t(isConsole(protocol) ? 'console.accountHint' : 'connect.entry.accountHint')">
          <template #default="{ describedby }">
            <input class="input" id="access-account" v-model="f.account" type="text" name="account" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" data-testid="access-entry-account" />
          </template>
        </FormField>
        <template v-if="protocol === 'rdp' || protocol === 'vnc'">
          <FormField v-if="protocol === 'rdp'" id="access-domain" :label="t('connect.field.domain')" optional>
            <template #default="{ describedby }">
              <input class="input" id="access-domain" v-model="f.domain" type="text" name="domain" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" data-testid="access-entry-domain" />
            </template>
          </FormField>
          <FormField v-if="protocol === 'vnc'" id="access-via" :label="t('connect.field.via')" optional :hint="t('connect.entry.viaHint')" :error="errors.via">
            <template #default="{ describedby, invalid }">
              <input class="input" id="access-via" v-model="f.via" type="text" name="via" autocomplete="off" autocapitalize="none" spellcheck="false" :placeholder="t('connect.entry.viaPlaceholder')" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="access-entry-via" @blur="blur('via')" />
            </template>
          </FormField>
        </template>
        <FormField id="access-label" :label="t('connect.field.label')" optional :hint="t('connect.entry.labelHint')">
          <template #default="{ describedby }">
            <input class="input" id="access-label" v-model="f.label" type="text" name="label" autocomplete="off" :aria-describedby="describedby" data-testid="access-entry-label" />
          </template>
        </FormField>
      </div>
      <p v-if="protocol === 'vnc' && !f.via.trim()" class="message" data-tone="warning" data-testid="access-entry-vnc-warning"><Icon name="alert" /><span>{{ t('connect.dialog.vncUnencrypted') }}</span></p>
      <p v-if="protocol === 'telnet'" class="message" data-tone="warning" data-testid="access-entry-telnet-warning"><Icon name="alert" /><span>{{ t('console.unencrypted.connect') }}</span></p>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="access-entry-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="access-entry-cancel" @click="close()">{{ t('connect.dialog.cancel') }}</button>
        <button type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="access-entry-save">
          <Icon name="check" />{{ editing ? t('connect.entry.save') : t('connect.entry.add') }}
        </button>
      </div>
    </form>
  </ModalDialog>
</template>
