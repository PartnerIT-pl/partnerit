<script setup lang="ts">
// The registration of a PartnerIT core, in two steps: where the core runs (this computer, a jumphost over the web
// (WSS), a jumphost over SSH), then what that way needs. It is the screen shown when the window has no core at all
// (CoreSetup.vue) and the dialog "Add a core" of the settings and of the screen of a failed link (CoreAddDialog.vue).
//
// Forms (forms/forms): every field has a visible label above it and its hint tied to it; a field is checked when the
// person leaves it after typing and again on submit, typing only clears its error, and a failed submit puts the
// keyboard on the first field in error. The submit button is never disabled to block the checks; it is disabled while
// the pairing runs, so the code is not sent twice. The checks repeat the window's (src-tauri/src/cores.rs), which
// decides. Multi-step: Back keeps what was typed, and a new step puts the keyboard on its heading.
//
// The pairing code (forms/sms-otp-form): one text field, not one box per character, in the monospace font and grouped
// as the core shows it (`ABCD-EFGH-JKMN-PQRS`); paste works; the hint is above the field. The code is read from the
// field when the form is sent and the field is emptied at once: it is not bound to any state of the page, not kept
// after the pairing, and never logged. A code that fails is typed again.
//
// "On this computer" asks the window to look for the local core again (`cores_detect`); when it is found the window
// links it and this screen goes by itself.
import { computed, nextTick, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi, type ApiError, type CoresView } from '../api'
import { codeChars, codeComplete, codeGroups, coreErrorText, cores, localListed } from '../cores'
import { clearSshLinkNotice, sshLink } from '../ssh-link'
import SshLinkNotice from './SshLinkNotice.vue'
import FormField from './ui/FormField.vue'
import Icon, { type IconName } from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'

type Kind = 'local' | 'wss' | 'ssh'
type Step = 'choose' | 'wss' | 'ssh'
type FieldName = 'name' | 'host' | 'port' | 'account' | 'code' | 'sshName' | 'destination' | 'options'

const props = withDefaults(
  defineProps<{
    /** Inside a dialog: the step's heading is an h2 and Cancel closes the dialog. */
    inDialog?: boolean
    /** Make the new core the active one. */
    activate?: boolean
    /** Start on this step, with these values typed (pairing a known WSS core again). */
    start?: Step
    preset?: { name?: string; host?: string; port?: number; account?: string; behindProxy?: boolean; connectAtStart?: boolean }
    /** The id of the step's heading, which names the dialog. */
    titleId?: string
  }>(),
  { inDialog: false, activate: false, start: 'choose', preset: undefined, titleId: 'core-register-title' },
)
const emit = defineEmits<{ done: [view: CoresView]; cancel: [] }>()
const { t, te } = useI18n()

const KINDS: { kind: Kind; icon: IconName }[] = [
  { kind: 'local', icon: 'monitor' },
  { kind: 'wss', icon: 'globe' },
  { kind: 'ssh', icon: 'terminal' },
]
const kinds = computed(() => KINDS.filter((k) => k.kind !== 'local' || !localListed()))

const step = ref<Step>(props.start)
const kind = ref<Kind | null>(props.start === 'choose' ? null : props.start)
const missing = ref(false)
/** `link`: an SSH core added and linked at once, while ssh may ask (SshLinkPromptDialog.vue opens over this form). */
const busy = ref<null | 'detect' | 'pair' | 'add' | 'link'>(null)
const notFound = ref(false)
const problem = ref<string | null>(null)

const wss = reactive({
  name: props.preset?.name ?? '',
  host: props.preset?.host ?? '',
  port: String(props.preset?.port ?? 7443),
  account: props.preset?.account ?? '',
  behindProxy: props.preset?.behindProxy ?? false,
  connectAtStart: props.preset?.connectAtStart ?? false,
})
const ssh = reactive({ name: '', destination: '', options: '', x11: false, agent: false, connectAtStart: false })
const errors = reactive<Partial<Record<FieldName, string>>>({})
/** The fields the person has typed in: a field is checked on leaving only after that. */
const edited = new Set<FieldName>()

const heading = ref<HTMLElement | null>(null)
const choices = ref<HTMLElement | null>(null)
const codeField = ref<HTMLInputElement | null>(null)
const more = ref<HTMLDetailsElement | null>(null)
const problemEl = ref<HTMLElement | null>(null)

const headingTag = computed(() => (props.inDialog ? 'h2' : 'h1'))

onMounted(() => {
  // A screen that has just opened has the keyboard on its heading; a dialog gives it to the element marked autofocus.
  if (!props.inDialog) heading.value?.focus()
})

// ---- checks of what was typed (the window checks again)

const HOST_LABEL = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/
const validHost = (h: string) => h.length > 0 && h.length <= 253 && h.split('.').every((l) => HOST_LABEL.test(l))
const validAccount = (a: string) => /^[a-z_][a-z0-9_-]{0,31}$/.test(a)
const validPort = (p: string) => /^\d{1,5}$/.test(p) && Number(p) >= 1 && Number(p) <= 65535
const validName = (n: string) => [...n].length <= 64 && !/\p{Cc}/u.test(n)
const validDestination = (d: string) => d.length > 0 && d.length <= 255 && !d.startsWith('-') && !/[\s\p{Cc}]/u.test(d)
const optionLines = () => ssh.options.split('\n').map((o) => o.trim()).filter(Boolean)
const validOption = (o: string) => /^[A-Za-z0-9]+=\S.*$/.test(o) && !/\p{Cc}/u.test(o)

function check(field: FieldName, submitting: boolean): string | null {
  switch (field) {
    case 'name':
      return validName(wss.name.trim()) ? null : t('errors.core_name_invalid')
    case 'sshName':
      return validName(ssh.name.trim()) ? null : t('errors.core_name_invalid')
    case 'host': {
      const h = wss.host.trim().replace(/\.$/, '')
      if (!h) return submitting ? t('cores.register.wss.hostMissing') : null
      return validHost(h) ? null : t('errors.core_host_invalid')
    }
    case 'port':
      return validPort(wss.port.trim()) ? null : t('errors.core_port_invalid')
    case 'account': {
      const a = wss.account.trim()
      if (!a) return submitting ? t('cores.register.wss.accountMissing') : null
      return validAccount(a) ? null : t('errors.core_account_invalid')
    }
    case 'code': {
      const v = codeField.value?.value ?? ''
      if (!v.trim()) return submitting ? t('cores.register.code.missing') : null
      if (codeChars(v) === null) return t('cores.register.code.characters')
      return codeComplete(v) ? null : t('errors.pairing_code_invalid')
    }
    case 'destination': {
      const d = ssh.destination.trim()
      if (!d) return submitting ? t('cores.register.ssh.destinationMissing') : null
      return validDestination(d) ? null : t('errors.core_destination_invalid')
    }
    case 'options':
      return optionLines().every(validOption) ? null : t('errors.core_option_invalid')
  }
}

function onInput(field: FieldName): void {
  edited.add(field)
  delete errors[field]
}

function onBlur(field: FieldName): void {
  if (!edited.has(field)) return
  const e = check(field, false)
  if (e) errors[field] = e
  else delete errors[field]
}

/** The code is grouped as it is typed, while the caret is at its end (an edit in the middle is left as it is). */
function onCodeInput(e: Event): void {
  onInput('code')
  const f = e.target as HTMLInputElement
  if (f.selectionStart !== f.value.length) return
  const grouped = codeGroups(f.value)
  if (grouped !== f.value) f.value = grouped
}

function onCodeBlur(): void {
  const f = codeField.value
  if (f && f.value) f.value = codeGroups(f.value)
  onBlur('code')
}

/** Checks the fields of a step; the keyboard goes to the first one in error. */
async function checkAll(fields: FieldName[]): Promise<boolean> {
  for (const f of fields) {
    const e = check(f, true)
    if (e) errors[f] = e
    else delete errors[f]
  }
  const first = fields.find((f) => errors[f])
  if (!first) return true
  await focusField(first)
  return false
}

async function focusField(f: FieldName): Promise<void> {
  if (f === 'port' && more.value) more.value.open = true
  await nextTick()
  document.getElementById(`core-${f}`)?.focus()
}

async function showProblem(text: string): Promise<void> {
  problem.value = text
  await nextTick()
  problemEl.value?.focus()
}

// ---- the steps

async function goTo(next: Step): Promise<void> {
  step.value = next
  problem.value = null
  await nextTick()
  heading.value?.focus()
}

async function choose(): Promise<void> {
  problem.value = null
  notFound.value = false
  if (!kind.value) {
    missing.value = true
    choices.value?.querySelector<HTMLInputElement>('input[type=radio]')?.focus()
    return
  }
  if (kind.value === 'local') {
    busy.value = 'detect'
    try {
      const view = await coresApi.detect()
      // Found: the window links it and leaves this screen by itself; in a dialog the list shows it.
      if (view.cores.some((c) => c.transport === 'local')) emit('done', view)
      else notFound.value = true
    } catch (e) {
      await showProblem(coreErrorText(t, te, asApiError(e)))
    } finally {
      busy.value = null
    }
    return
  }
  await goTo(kind.value)
}

/** Where an error of the window belongs: on its field, or under the form. */
const FIELD_OF: Record<string, FieldName> = {
  core_name_invalid: 'name',
  core_host_invalid: 'host',
  core_account_invalid: 'account',
  core_port_invalid: 'port',
  pairing_code_invalid: 'code',
  wrong_pairing_code: 'code',
  no_pairing_code: 'code',
  bad_pairing_proof: 'code',
  core_destination_invalid: 'destination',
  core_option_invalid: 'options',
}

async function refused(e: ApiError, sshForm: boolean): Promise<void> {
  let field = FIELD_OF[e.code]
  if (sshForm && field === 'name') field = 'sshName'
  if (field) {
    errors[field] = coreErrorText(t, te, e)
    await focusField(field)
  } else {
    await showProblem(coreErrorText(t, te, e))
  }
}

async function pair(): Promise<void> {
  problem.value = null
  if (busy.value || !(await checkAll(['name', 'host', 'port', 'account', 'code']))) return
  const field = codeField.value!
  // Read once and emptied at once: the code goes to the window and nowhere else.
  let code: string | null = field.value
  field.value = ''
  busy.value = 'pair'
  try {
    const view = await coresApi.registerWss(
      {
        name: wss.name.trim() || undefined,
        host: wss.host.trim(),
        port: Number(wss.port.trim()),
        account: wss.account.trim(),
        behindProxy: wss.behindProxy,
        activate: props.activate,
        connectAtStart: wss.connectAtStart,
      },
      code,
    )
    code = null
    emit('done', view)
  } catch (e) {
    code = null
    await refused(asApiError(e), false)
  } finally {
    busy.value = null
  }
}

async function addSsh(): Promise<void> {
  problem.value = null
  if (busy.value || !(await checkAll(['sshName', 'destination', 'options']))) return
  // The window links the new core at once when it becomes the active one (app_state.rs `register_ssh`).
  busy.value = props.activate || !cores.view?.active ? 'link' : 'add'
  try {
    const view = await coresApi.registerSsh({
      name: ssh.name.trim() || undefined,
      destination: ssh.destination.trim(),
      options: optionLines(),
      forwardX11: ssh.x11,
      forwardAgent: ssh.agent,
      activate: props.activate,
      connectAtStart: ssh.connectAtStart,
    })
    emit('done', view)
  } catch (e) {
    await refused(asApiError(e), true)
  } finally {
    busy.value = null
    clearSshLinkNotice()
  }
}

// The keyboard was on the submit button, which is disabled while the core is linked: when a question of ssh closes,
// it comes back to the line that says the link is being made, not to the page's body.
const busyEl = ref<HTMLElement | null>(null)
watch(
  () => sshLink.questions.length,
  (n, before) => {
    if (n || !before || busy.value !== 'link') return
    requestAnimationFrame(() => {
      const now = document.activeElement
      if (!now || now === document.body) busyEl.value?.focus()
    })
  },
  { flush: 'post' },
)

function submit(): void {
  if (step.value === 'choose') void choose()
  else if (step.value === 'wss') void pair()
  else void addSsh()
}

// Pairing a known core again (a preset address on the WSS step) says so, with the core's name.
const repairing = computed(() => Boolean(props.preset) && step.value === 'wss')
const title = computed(() =>
  repairing.value
    ? t('cores.register.repair.title', { name: props.preset?.name || props.preset?.host || '' })
    : t(`cores.register.${step.value}.title`),
)
</script>

<template>
  <form class="core-register" novalidate :data-step="step" data-testid="core-register" :aria-busy="busy ? 'true' : undefined" @submit.prevent="submit">
    <header class="core-register-head">
      <!-- In a dialog the choice step opens with the keyboard on its heading too: a ring on the first way would read as
           a choice already made (as on the first-start screen). -->
      <component :is="headingTag" :id="titleId" ref="heading" tabindex="-1" :autofocus="inDialog && step === 'choose'" data-testid="core-register-title">{{ title }}</component>
      <p v-if="step !== 'choose'" class="muted">{{ repairing ? t('cores.register.repair.intro') : t(`cores.register.${step}.intro`) }}</p>
    </header>

    <!-- 1. Where the core runs: a radio group (forms/forms: 2 to 5 options as visible radio buttons). -->
    <template v-if="step === 'choose'">
      <fieldset class="setting-set" :aria-describedby="missing ? 'core-kind-missing' : undefined">
        <legend class="visually-hidden">{{ t('cores.register.choose.legend') }}</legend>
        <div ref="choices" class="core-kinds">
          <label v-for="k in kinds" :key="k.kind" class="core-kind" :data-checked="kind === k.kind" :data-testid="`core-kind-${k.kind}`">
            <input
              v-model="kind"
              type="radio"
              name="core-kind"
              :value="k.kind"
              :aria-describedby="`core-kind-${k.kind}-hint`"
              :data-testid="`core-kind-radio-${k.kind}`"
              @change="missing = false; notFound = false"
            />
            <Icon :name="k.icon" />
            <span class="core-kind-title">{{ t(`cores.register.kind.${k.kind}.title`) }}</span>
            <span :id="`core-kind-${k.kind}-hint`" class="core-kind-hint">{{ t(`cores.register.kind.${k.kind}.hint`) }}</span>
          </label>
        </div>
      </fieldset>
      <p v-if="missing" id="core-kind-missing" class="field-error" role="alert" data-testid="core-kind-missing">
        <Icon name="alert" /><span>{{ t('cores.register.choose.missing') }}</span>
      </p>
      <p v-if="notFound" class="message" data-tone="warning" role="alert" data-testid="core-local-not-found">
        <Icon name="alert" /><span>{{ t('cores.register.local.notFound') }}</span>
      </p>
    </template>

    <!-- 2a. A core on a jumphost over the web: its address, the account and the pairing code. -->
    <template v-else-if="step === 'wss'">
      <div class="field-pair">
        <FormField id="core-host" :label="t('cores.register.wss.host')" :hint="t('cores.register.wss.hostHint')" :error="errors.host" error-testid="core-host-error">
          <template #default="{ describedby, invalid }">
            <input
              id="core-host"
              v-model="wss.host"
              class="input"
              type="text"
              name="core-host"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              :autofocus="inDialog"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              data-testid="core-host"
              @input="onInput('host')"
              @blur="onBlur('host')"
            />
          </template>
        </FormField>
        <FormField id="core-account" :label="t('cores.register.wss.account')" :hint="t('cores.register.wss.accountHint')" :error="errors.account" error-testid="core-account-error">
          <template #default="{ describedby, invalid }">
            <input
              id="core-account"
              v-model="wss.account"
              class="input"
              type="text"
              name="core-account"
              autocomplete="off"
              autocapitalize="none"
              autocorrect="off"
              spellcheck="false"
              :aria-describedby="describedby"
              :aria-invalid="invalid"
              data-testid="core-account"
              @input="onInput('account')"
              @blur="onBlur('account')"
            />
          </template>
        </FormField>
      </div>
      <div class="field">
        <label for="core-code">{{ t('cores.register.code.label') }}</label>
        <p id="core-code-hint" class="field-hint">
          {{ t('cores.register.code.hintBefore') }} <code class="core-command">partnerit-core pair</code> {{ t('cores.register.code.hintAfter') }}
        </p>
        <input
          id="core-code"
          ref="codeField"
          class="input mono pairing-code"
          type="text"
          name="core-code"
          autocomplete="one-time-code"
          autocapitalize="characters"
          autocorrect="off"
          spellcheck="false"
          placeholder="ABCD-EFGH-JKMN-PQRS"
          :aria-describedby="errors.code ? 'core-code-error core-code-hint' : 'core-code-hint'"
          :aria-invalid="errors.code ? true : undefined"
          data-testid="core-code"
          @input="onCodeInput"
          @blur="onCodeBlur"
        />
        <p v-if="errors.code" id="core-code-error" class="field-error" data-testid="core-code-error"><Icon name="alert" /><span>{{ errors.code }}</span></p>
      </div>
      <FormField id="core-name" :label="t('cores.register.name')" :hint="t('cores.register.wss.nameHint')" :error="errors.name" error-testid="core-name-error">
        <template #default="{ describedby, invalid }">
          <input
            id="core-name"
            v-model="wss.name"
            class="input"
            type="text"
            name="core-name"
            autocomplete="off"
            :aria-describedby="describedby"
            :aria-invalid="invalid"
            data-testid="core-name"
            @input="onInput('name')"
            @blur="onBlur('name')"
          />
        </template>
      </FormField>
      <div class="setting-choice">
        <label class="choice">
          <input v-model="wss.connectAtStart" type="checkbox" aria-describedby="core-at-start-hint" data-testid="core-connect-at-start" />
          <span>{{ t('cores.register.atStart') }}</span>
        </label>
        <p id="core-at-start-hint" class="field-hint">{{ t('cores.register.atStartHint') }}</p>
      </div>
      <details ref="more" class="core-more" :open="wss.port !== '7443' || wss.behindProxy || undefined">
        <summary>{{ t('cores.register.wss.more') }}</summary>
        <div class="core-more-body">
          <FormField id="core-port" :label="t('cores.register.wss.port')" :hint="t('cores.register.wss.portHint')" :error="errors.port" error-testid="core-port-error">
            <template #default="{ describedby, invalid }">
              <input
                id="core-port"
                v-model="wss.port"
                class="input input-short"
                type="text"
                inputmode="numeric"
                name="core-port"
                autocomplete="off"
                :aria-describedby="describedby"
                :aria-invalid="invalid"
                data-testid="core-port"
                @input="onInput('port')"
                @blur="onBlur('port')"
              />
            </template>
          </FormField>
          <div class="setting-choice">
            <label class="choice">
              <input v-model="wss.behindProxy" type="checkbox" aria-describedby="core-proxy-hint" data-testid="core-behind-proxy" />
              <span>{{ t('cores.register.wss.proxy') }}</span>
            </label>
            <p id="core-proxy-hint" class="field-hint">{{ t('cores.register.wss.proxyHint') }}</p>
          </div>
        </div>
      </details>
    </template>

    <!-- 2b. A core on a jumphost over SSH: the destination as ssh takes it, its options and the forwardings. -->
    <template v-else>
      <FormField id="core-destination" :label="t('cores.register.ssh.destination')" :hint="t('cores.register.ssh.destinationHint')" :error="errors.destination" error-testid="core-destination-error">
        <template #default="{ describedby, invalid }">
          <input
            id="core-destination"
            v-model="ssh.destination"
            class="input"
            type="text"
            name="core-destination"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            :autofocus="inDialog"
            :aria-describedby="describedby"
            :aria-invalid="invalid"
            data-testid="core-destination"
            @input="onInput('destination')"
            @blur="onBlur('destination')"
          />
        </template>
      </FormField>
      <FormField id="core-options" :label="t('cores.register.ssh.options')" :hint="t('cores.register.ssh.optionsHint')" :error="errors.options" error-testid="core-options-error">
        <template #default="{ describedby, invalid }">
          <textarea
            id="core-options"
            v-model="ssh.options"
            class="input mono"
            rows="2"
            name="core-options"
            autocomplete="off"
            autocapitalize="none"
            autocorrect="off"
            spellcheck="false"
            :aria-describedby="describedby"
            :aria-invalid="invalid"
            data-testid="core-options"
            @input="onInput('options')"
            @blur="onBlur('options')"
          ></textarea>
        </template>
      </FormField>
      <FormField id="core-sshName" :label="t('cores.register.name')" :hint="t('cores.register.ssh.nameHint')" :error="errors.sshName" error-testid="core-ssh-name-error">
        <template #default="{ describedby, invalid }">
          <input
            id="core-sshName"
            v-model="ssh.name"
            class="input"
            type="text"
            name="core-ssh-name"
            autocomplete="off"
            :aria-describedby="describedby"
            :aria-invalid="invalid"
            data-testid="core-ssh-name"
            @input="onInput('sshName')"
            @blur="onBlur('sshName')"
          />
        </template>
      </FormField>
      <div class="setting-choice">
        <label class="choice">
          <input v-model="ssh.connectAtStart" type="checkbox" aria-describedby="core-ssh-at-start-hint" data-testid="core-connect-at-start" />
          <span>{{ t('cores.register.atStart') }}</span>
        </label>
        <p id="core-ssh-at-start-hint" class="field-hint">{{ t('cores.register.atStartHint') }}</p>
      </div>
      <fieldset class="setting-set">
        <legend>{{ t('cores.register.ssh.forwarding') }}</legend>
        <div class="setting-choice">
          <label class="choice">
            <input v-model="ssh.x11" type="checkbox" aria-describedby="core-x11-hint" data-testid="core-forward-x11" />
            <span>{{ t('cores.register.ssh.x11') }}</span>
          </label>
          <p id="core-x11-hint" class="field-hint" :data-tone="ssh.x11 ? 'warning' : undefined">
            <Icon v-if="ssh.x11" name="alert" />{{ t('cores.register.ssh.x11Hint') }}
          </p>
        </div>
        <div class="setting-choice">
          <label class="choice">
            <input v-model="ssh.agent" type="checkbox" aria-describedby="core-agent-hint" data-testid="core-forward-agent" />
            <span>{{ t('cores.register.ssh.agent') }}</span>
          </label>
          <p id="core-agent-hint" class="field-hint" :data-tone="ssh.agent ? 'warning' : undefined">
            <Icon v-if="ssh.agent" name="alert" />{{ t('cores.register.ssh.agentHint') }}
          </p>
        </div>
      </fieldset>
    </template>

    <p v-if="problem" ref="problemEl" class="message" data-tone="danger" role="alert" tabindex="-1" data-testid="core-register-problem">
      <Icon name="alert" /><span>{{ problem }}</span>
    </p>
    <div v-if="busy" ref="busyEl" class="core-register-busy" role="status" tabindex="-1" data-testid="core-register-busy" :data-busy="busy">
      <LoadingState :label="t(`cores.register.busy.${busy}`)" />
      <span>{{ t(`cores.register.busy.${busy}`) }}</span>
    </div>
    <SshLinkNotice v-if="busy === 'link'" />

    <div class="actions core-register-actions">
      <button v-if="step !== 'choose' && start === 'choose'" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-register-back" @click="goTo('choose')">
        <Icon name="arrowLeft" />{{ t('cores.register.back') }}
      </button>
      <button v-if="inDialog" type="button" class="btn" :disabled="Boolean(busy)" data-testid="core-register-cancel" @click="emit('cancel')">{{ t('cores.register.cancel') }}</button>
      <button type="submit" class="btn btn-primary" :disabled="Boolean(busy)" data-testid="core-register-submit">
        {{ repairing ? t('cores.register.repair.submit') : t(`cores.register.submit.${step === 'choose' && kind === 'local' ? 'local' : step}`) }}
      </button>
    </div>
  </form>
</template>
