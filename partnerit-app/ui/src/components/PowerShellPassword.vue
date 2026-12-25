<script setup lang="ts">
// A password for the person's commands in an RDP session's PowerShell: it becomes a variable there, so it is never written in a
// command. A dialog of its own, apart from the command line, with one hidden field.
//
// The value is in the field alone and in nothing Vue knows. It leaves the field before the core is asked (powershell-log.ts
// `sendSecret`), so the field is empty after a refusal too, and when the dialog goes away for any reason. What becomes of the
// variable is said before the field, and the button waits until that was in view (ui/ApproveButton.vue).
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { codeParts } from '../code-parts'
import { variableForm, variableName } from '../powershell-log'
import type { PowerShellSession } from '../powershell-session'
import { powershellError } from '../powershell-text'
import ApproveButton from './ui/ApproveButton.vue'
import CodeText from './ui/CodeText.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ session: PowerShellSession }>()
const emit = defineEmits<{ close: []; done: [variable: string] }>()
const { t, te } = useI18n()
const variable = ref('')
const account = ref('')
const secret = ref<HTMLInputElement | null>(null)
const rules = ref<HTMLElement | null>(null)
const sending = ref(false)
type Field = 'variable' | 'account' | 'value'
const wrong = ref<Partial<Record<Field, string>>>({})
const problem = ref('')
let left = false

const name = computed(() => variableName(variable.value))
/** The variable in use, as soon as its name is one. */
const example = computed(() => {
  const v = `$${variableForm(name.value) ? name.value : 'db'}`
  return account.value.trim() ? `Invoke-Command -ComputerName srv01 -Credential ${v} { hostname }` : `Set-LocalUser -Name svc -Password ${v}`
})
const FIELD: Record<string, Field> = { bad_variable: 'variable', bad_account: 'account', bad_password_length: 'value' }
const ID: Record<Field, string> = { variable: 'powershell-variable', account: 'powershell-account', value: 'powershell-secret' }

function clear(): void {
  if (secret.value) secret.value.value = ''
}
async function refuse(field: Field, text: string): Promise<void> {
  wrong.value = { [field]: text }
  await nextTick()
  document.getElementById(ID[field])?.focus()
}

async function submit(): Promise<void> {
  const field = secret.value
  if (!field || sending.value) return
  problem.value = ''
  if (!variableForm(name.value)) return refuse('variable', t('powershell.error.bad_variable'))
  if (!field.value) return refuse('value', t('powershell.password.empty'))
  wrong.value = {}
  sending.value = true
  try {
    await props.session.setPassword(name.value, account.value.trim() || null, field)
    if (!left) emit('done', `$${name.value}`)
  } catch (e) {
    if (left) return
    sending.value = false
    const error = asApiError(e)
    const at = error.code === 'session_failed' ? FIELD[String((error.data as { kind?: string } | undefined)?.kind)] : undefined
    if (at) return refuse(at, powershellError(t, te, error))
    problem.value = powershellError(t, te, error)
    await nextTick()
    secret.value?.focus()
  } finally {
    clear()
  }
}
function close(): void {
  clear()
  emit('close')
}
onBeforeUnmount(() => {
  left = true
  clear()
})
</script>

<template>
  <ModalDialog labelledby="powershell-password-title" describedby="powershell-password-rules" @cancel="close" @dismissed="close">
    <form class="modal-body" data-testid="powershell-password" autocomplete="off" @submit.prevent="submit()">
      <div class="modal-head">
        <Icon name="key" />
        <h2 id="powershell-password-title">{{ t('powershell.password.title') }}</h2>
      </div>
      <ScrollArea :label="t('powershell.password.scroll')">
        <div id="powershell-password-rules" ref="rules" class="stack ps-password-rules" data-decided data-testid="powershell-password-rules">
          <p>{{ t('powershell.password.what') }}</p>
          <ul>
            <li>{{ t('powershell.password.removed') }}</li>
            <li>{{ t('powershell.password.replaced') }}</li>
            <li>{{ t('powershell.password.copied') }}</li>
          </ul>
        </div>
        <FormField id="powershell-variable" v-slot="{ describedby, invalid }" :label="t('powershell.password.variable')" :hint="t('powershell.password.variableHint')" :error="wrong.variable" error-testid="powershell-variable-error">
          <span class="ps-variable"><span aria-hidden="true">$</span><input id="powershell-variable" v-model="variable" class="input mono" name="powershell-variable" maxlength="65" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" autofocus :aria-describedby="describedby" :aria-invalid="invalid" :disabled="sending" data-testid="powershell-variable" @input="delete wrong.variable" /></span>
        </FormField>
        <FormField id="powershell-account" v-slot="{ describedby, invalid }" optional :label="t('powershell.password.account')" :hint="t('powershell.password.accountHint')" :error="wrong.account">
          <input id="powershell-account" v-model="account" class="input" name="powershell-account" maxlength="256" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" :disabled="sending" data-testid="powershell-account" @input="delete wrong.account" />
        </FormField>
        <FormField id="powershell-secret" v-slot="{ describedby, invalid }" :label="t('powershell.password.value')" :error="wrong.value" error-testid="powershell-secret-error" :note="t('powershell.password.kept')">
          <input id="powershell-secret" ref="secret" type="password" class="input" name="powershell-secret" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" :disabled="sending" data-testid="powershell-secret" @input="delete wrong.value" />
        </FormField>
        <p class="field-hint" data-testid="powershell-password-use"><CodeText :parts="codeParts(t, 'powershell.password.use', { example })" /></p>
      </ScrollArea>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="powershell-password-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="powershell-password-cancel" @click="close">{{ t('sessions.confirm.cancel') }}</button>
        <ApproveButton own type="submit" class="btn btn-primary" :region="() => rules" :busy="sending" data-testid="powershell-password-ok">{{ t(sending ? 'powershell.password.sending' : 'powershell.password.ok') }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
