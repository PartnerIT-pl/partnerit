<script setup lang="ts">
// "Connect to a new address" (owner's decision of 2026-12-16, point 6): the connection to an address the registry does not
// have, opened by the last row of the host picker (HostPicker.vue), and to a serial port, which has no address (SerialFields.vue). The form of ConnectDialog.vue without a recorded way
// in: the person says the protocol, and the fields that protocol needs (a port left empty is its default), prefilled from
// what they typed. It says that nothing is recorded yet: the core records the host only after the login (or the
// connection) has succeeded. An address pasted with its port or account (`admin@10.0.0.5:2222`) is taken apart when the
// person leaves the field. No password is asked here. The attempt runs as in ConnectDialog.vue (connect-run.ts).
// A web panel also says how it is reached (WebWayFields.vue, job-2ona): directly by default, or through a tunnel the core
// opens; a dialog opened from a cluster's or a cloud account's page starts with that way and its binding chosen.
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { addressText, checkCores, connectUi, DEFAULT_PORT, hostAt, isConsole, openConnectAddress, PROTOCOLS, typedAddress, type ConnectDraft, type Protocol, type TypedAddress } from '../access'
import { protocolName } from '../access-text'
import { shownCore } from '../api'
import { focusWithProblem, useConnectRun } from '../connect-run'
import { coreLabel } from '../cores'
import { hostName } from '../registry'
import { questionCovers } from '../question-turn'
import { useRdpSignIn } from '../rdp-sign-in'
import { argsTunnel, emptyWay, readWay, type WayDraft, type WayField } from '../web-ways'
import { emptySerial, lineArgs, portName, validBaud, type SerialDraft } from '../serial-line'
import ConnectCoreField from './ConnectCoreField.vue'
import ConnectProgress from './ConnectProgress.vue'
import RdpSignInFields from './RdpSignInFields.vue'
import SerialFields from './SerialFields.vue'
import WebWayFields from './WebWayFields.vue'
import ApproveButton from './ui/ApproveButton.vue'
import CopyCommand from './ui/CopyCommand.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ typed: TypedAddress; draft?: ConnectDraft }>()
const { t } = useI18n()

const from = props.draft
const protocol = ref<Protocol>(from?.protocol ?? props.typed.protocol ?? 'ssh')
const address = ref(from?.address ?? props.typed.address)
const port = ref(from?.port ?? String(props.typed.port ?? ''))
const account = ref(from?.account ?? props.typed.account ?? '')
const domain = ref(from?.domain ?? '')
const { way: signIn, device, check: checkSignIn, args: signInArgs, change: changeSignIn } = useRdpSignIn(t, from)
const via = ref(from?.via ?? '')
const url = ref(from?.url ?? props.typed.url ?? '')
const way = ref<WayDraft>(from?.web ?? emptyWay())
const serial = ref<SerialDraft>(from?.serial ?? emptySerial())
const serialErrors = ref<{ port?: string; baud?: string }>({})
const wayErrors = ref<Partial<Record<WayField, string>>>({})
type Field = 'address' | 'port' | 'account' | 'device' | 'via' | 'url'
const errors = ref<Partial<Record<Field, string>>>({})

const { problem, problemCommand, offer, request, attempt, stuck, spoken, run, stop, dismiss, dismissed } = useConnectRun({ close, back, returned })

// The web panel's URL starts from the address typed; the person adds the path.
watch(
  protocol,
  (p) => {
    errors.value = {}
    wayErrors.value = {}
    serialErrors.value = {}
    problem.value = null
    if (p === 'web' && !url.value && address.value.trim()) url.value = `https://${addressText(address.value.trim(), Number(port.value) || null)}/`
  },
  { immediate: true },
)

watch(signIn, () => {
  delete errors.value.account
  delete errors.value.device
})
/** The server takes only the other way to sign in: the form goes on with it. */
function useOffer(): void {
  if (!offer.value) return
  problem.value = null
  changeSignIn(offer.value, account.value, address.value)
}

/** An address typed with its port or account: each goes to its own field. */
function split(): void {
  const a = typedAddress(address.value)
  if (!a || a.url) return
  address.value = a.address
  if (a.port !== null) port.value = String(a.port)
  if (a.account) account.value = a.account
}

const shown = shownCore()
const choices = computed(() => checkCores(shown).map((row) => ({ id: row.id, label: coreLabel(t, row) })))
const core = ref<string | null>(from?.core ?? shown)
/** A recorded host that has the address already (the person asked for other connection details). */
const known = computed(() => {
  if (protocol.value === 'serial') return undefined
  const at = protocol.value === 'web' ? typedAddress(url.value)?.address : address.value.trim()
  return core.value === shown && at ? hostAt(at) : undefined
})
const unencrypted = computed(() => (protocol.value === 'vnc' && !via.value.trim()) || protocol.value === 'telnet')
/** Nothing later may say it again (a server without a password): it has been in view before the button connects. */
const warning = ref<HTMLElement | null>(null)
const warned = () => warning.value
/** The machine as the fields name it now, else as it was first typed. */
const machine = computed(() => typedAddress(protocol.value === 'web' ? url.value : address.value)?.address ?? props.typed.address)

function check(): number | null {
  const e: Partial<Record<Field, string>> = {}
  const n = port.value.trim() ? Number(port.value) : null
  serialErrors.value = protocol.value === 'serial' ? { port: serial.value.port ? undefined : t('console.serial.portNeeded'), baud: validBaud(serial.value.baud) ? undefined : t('console.serial.speedInvalid') } : {}
  if (protocol.value === 'serial') {
    // Said above.
  } else if (protocol.value === 'web') {
    if (typedAddress(url.value)?.protocol !== 'web') e.url = t('connect.entry.urlInvalid')
    wayErrors.value = readWay(t, way.value, url.value, false).errors
  } else {
    const a = typedAddress(address.value)
    if (!a || a.url) e.address = t('connect.entry.addressNeeded')
    if (n !== null && !(Number.isInteger(n) && n >= 1 && n <= 65535)) e.port = t('connect.entry.portInvalid')
    if (protocol.value === 'ssh' && !account.value.trim()) e.account = t('connect.dialog.accountNeeded')
    if (protocol.value === 'rdp') Object.assign(e, checkSignIn(account.value, a?.address ?? ''))
    if (protocol.value === 'vnc' && via.value.trim() && !typedAddress(via.value)?.account) e.via = t('connect.entry.viaInvalid')
  }
  errors.value = e
  return n
}

async function connect(): Promise<void> {
  if (attempt.value) return
  split()
  const typed = check()
  if (Object.keys(errors.value).length || serialErrors.value.port || serialErrors.value.baud || (protocol.value === 'web' && Object.keys(wayErrors.value).length)) {
    requestAnimationFrame(() => document.querySelector<HTMLElement>('.connect-dialog [aria-invalid=true]')?.focus())
    return
  }
  const to = { host: machine.value, core: core.value }
  const p = protocol.value
  if (p === 'web') {
    const args = readWay(t, way.value, url.value, false).args ?? {}
    return run({ ...to, kind: 'web', target: url.value.trim(), tunnel: argsTunnel(args), open: { url: url.value.trim(), ...args } })
  }
  if (p === 'serial') {
    const { port: serialPort, device } = serial.value
    return run({ host: portName(device ?? serialPort), core: core.value, kind: 'console', target: serialPort, open: { interface: 'serial', serialPort, line: lineArgs(serial.value) } })
  }
  const at = { address: address.value.trim(), port: typed ?? DEFAULT_PORT[p] }
  const target = addressText(at.address, at.port)
  const acc = account.value.trim() || null
  if (p === 'ssh') return run({ ...to, kind: 'ssh', target, open: { ...at, account: acc } })
  if (p === 'rdp') return run({ ...to, kind: 'rdp', target, open: { ...at, account: acc, ...signInArgs(domain.value) } })
  if (p === 'telnet') return run({ ...to, kind: 'console', target, open: { interface: 'telnet', ...at, ...(acc ? { account: acc } : {}) } })
  return run({ ...to, kind: 'vnc', target, open: { ...at, account: acc, via: via.value.trim() || null } })
}

/** The form is back after an attempt: the keyboard goes to the address, the likeliest thing to correct. The
 *  sign-in with an Entra account failed after the address had answered: to Connect, which tries again. */
function returned(): void {
  void nextTick(() => focusWithProblem(offer.value ? '[data-testid=connect-other-way]' : protocol.value === 'rdp' && signIn.value === 'entra' ? '[data-testid=connect-ok]' : protocol.value === 'web' && way.value.way !== 'direct' ? '[data-testid=web-way-choice] input:checked' : protocol.value === 'serial' ? '[data-testid=serial-port] input:checked, [data-testid=serial-speed]' : '[data-testid=connect-address], [data-testid=connect-url-field]'))
}
/** Opens this dialog again as it is now. */
function back(): () => void {
  const typed = props.typed
  const draft: ConnectDraft = { protocol: protocol.value, address: address.value, port: port.value, account: account.value, domain: domain.value, via: via.value, url: url.value, core: core.value, web: way.value, serial: serial.value, signIn: signIn.value, device: device.value }
  return () => openConnectAddress(typed, draft)
}
function close(): void {
  connectUi.address = null
}
</script>

<template>
  <ModalDialog labelledby="connect-title" describedby="connect-hint" :under="questionCovers" @cancel="dismiss()" @dismissed="dismissed()">
    <form class="modal-body connect-dialog" data-testid="connect-dialog" data-new="true" :data-protocol="protocol" :data-state="attempt ? 'connecting' : 'form'" novalidate @submit.prevent="connect()">
      <ConnectProgress v-if="attempt && request" :attempt="attempt" :request="request" :stuck="stuck" @stop="stop()" />
      <template v-else>
        <div class="modal-head">
          <Icon name="plug" />
          <h2 id="connect-title">{{ protocol === 'serial' ? t('console.connectSerialTitle') : t('connect.dialog.title', { host: machine }) }}</h2>
        </div>
        <p v-if="protocol !== 'serial'" class="session-note" data-testid="connect-new-note" :data-known="known?.host_id">
          <Icon name="info" />
          <span v-if="known">{{ t('connect.address.known', { host: hostName(known) }) }}</span>
          <span v-else-if="protocol === 'telnet' && port.trim() && Number(port) !== 23">{{ t('console.notRecorded') }}</span>
          <span v-else>{{ t(protocol === 'ssh' || protocol === 'rdp' ? 'connect.address.newLogin' : 'connect.address.newConnection') }}</span>
        </p>
        <fieldset class="choice-list access-entry-protocols">
          <legend>{{ t('connect.entry.protocol') }}</legend>
          <!-- Some WebViews do not move the keyboard to a radio button that is clicked: its ring stayed on the one before. -->
          <label v-for="p in PROTOCOLS" :key="p" class="choice" data-testid="connect-protocol" :data-protocol="p">
            <input v-model="protocol" type="radio" name="connect-protocol" :value="p" :autofocus="protocol === p" @change="($event.target as HTMLInputElement).focus()" />
            <span class="choice-text"><span>{{ protocolName(t, p) }}</span></span>
          </label>
        </fieldset>
        <!-- Above the field the keyboard returns to, so both are in view in a small window. -->
        <div v-if="problem" class="message" data-tone="danger" role="alert" data-testid="connect-problem">
          <Icon name="alert" />
          <div class="stack"><p>{{ problem }}</p><template v-if="problemCommand"><CopyCommand :command="problemCommand" testid="connect-problem-command" /><p>{{ t('web.way.problem.runYourself') }}</p></template><div v-if="offer"><button type="button" class="btn btn-sm" data-testid="connect-other-way" @click="useOffer()">{{ t(`rdp.signIn.use.${offer}`) }}</button></div></div>
        </div>
        <div class="connect-fields" data-testid="connect-fields" :data-protocol="protocol">
          <FormField v-if="protocol === 'web'" id="connect-url-field" :label="t('connect.field.url')" :hint="t('connect.entry.urlHint')" :error="errors.url">
            <template #default="{ describedby, invalid }">
              <input id="connect-url-field" v-model="url" class="input" type="url" name="url" required autocomplete="off" spellcheck="false" placeholder="https://" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-url-field" @input="delete errors.url" />
            </template>
          </FormField>
          <WebWayFields v-if="protocol === 'web'" v-model="way" :url="url" :errors="wayErrors" :bound="null" :core="core" @edited="(f) => f !== 'way' && delete wayErrors[f]" />
          <template v-else-if="protocol === 'serial'">
            <ConnectCoreField v-model="core" :choices="choices" :label="t('console.serial.core')" :hint="t('console.serial.coreHint')" />
            <SerialFields v-model="serial" :core="core" :errors="serialErrors" ready :refused="Boolean(problem)" @edited="(f) => delete serialErrors[f]" />
          </template>
          <template v-else>
          <div class="field-row">
            <FormField id="connect-address" :label="t('connect.field.address')" :hint="t('connect.entry.addressHintNone')" :error="errors.address">
              <template #default="{ describedby, invalid }">
                <input id="connect-address" v-model="address" class="input" type="text" name="address" required autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-address" @input="delete errors.address" @change="split()" />
              </template>
            </FormField>
            <FormField id="connect-port" :label="t('connect.field.port')" optional :hint="t('connect.field.portEmpty', { port: DEFAULT_PORT[protocol] })" :error="errors.port">
              <template #default="{ describedby, invalid }">
                <input id="connect-port" v-model="port" type="text" inputmode="numeric" name="port" autocomplete="off" class="input connect-port" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-port" @input="delete errors.port" />
              </template>
            </FormField>
            <FormField v-if="protocol !== 'vnc' && protocol !== 'rdp'" id="connect-account" :label="t('connect.field.account')" :optional="protocol === 'telnet'" :hint="protocol === 'telnet' ? t('console.accountHint') : null" :error="errors.account" error-testid="connect-account-error">
              <template #default="{ describedby, invalid }">
                <input id="connect-account" v-model="account" class="input" type="text" name="account" :required="protocol !== 'telnet'" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-account" @input="delete errors.account" />
              </template>
            </FormField>
            <FormField v-if="protocol === 'vnc'" id="connect-via" :label="t('connect.field.via')" optional :hint="t('connect.entry.viaHint')" :error="errors.via">
              <template #default="{ describedby, invalid }">
                <input id="connect-via" v-model="via" class="input" type="text" name="via" autocomplete="off" autocapitalize="none" spellcheck="false" :placeholder="t('connect.entry.viaPlaceholder')" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-via" @input="delete errors.via" />
              </template>
            </FormField>
          </div>
          <RdpSignInFields v-if="protocol === 'rdp'" v-model:way="signIn" v-model:account="account" v-model:domain="domain" v-model:device="device" :address="address" :errors="errors" @edited="(f) => delete errors[f]" />
          </template>
          <p v-if="unencrypted" ref="warning" class="message" data-decided data-tone="warning" :data-testid="`connect-${protocol}-warning`"><Icon name="alert" /><span>{{ t(protocol === 'telnet' ? 'console.unencrypted.connect' : 'connect.address.vncUnencrypted') }}</span></p>
        </div>
        <ConnectCoreField v-if="protocol !== 'serial'" v-model="core" :choices="choices" :hint="t(protocol === 'telnet' ? 'console.coreHint' : 'connect.address.coreHint')" />
        <p id="connect-hint" class="field-hint">{{ t(isConsole(protocol) ? 'console.noPassword' : protocol === 'rdp' && signIn === 'entra' ? 'rdp.signIn.hint' : 'connect.dialog.hint') }}</p>
        <div class="actions">
          <button type="button" class="btn" data-testid="connect-cancel" @click="close()">{{ t('connect.dialog.cancel') }}</button>
          <ApproveButton own :when="unencrypted" :region="warned" type="submit" class="btn btn-primary" data-testid="connect-ok"><Icon name="plug" />{{ t('connect.dialog.connect') }}</ApproveButton>
        </div>
      </template>
      <!-- Outside the form and the progress, which take turns: a region has to be there before its text. -->
      <span class="visually-hidden" role="status" data-testid="connect-spoken">{{ spoken }}</span>
    </form>
  </ModalDialog>
</template>
