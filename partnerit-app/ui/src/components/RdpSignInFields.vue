<script setup lang="ts">
// How the person signs in to a remote desktop, in both Connect dialogs (job-eblc): one radio group, a password (as always) or a
// Microsoft Entra account, and the fields that way needs. An Entra account has no Windows domain, but the computer needs its
// name there: taken from the address where that is a name, and asked for where it is not, said before anything is tried.
// What was typed for the other way stays, so choosing between the two loses nothing. The slot is one more field of the row.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { deviceFrom, type SignInWay } from '../entra-rules'
import FormField from './ui/FormField.vue'

const props = defineProps<{ address: string; accountHint?: string | null; errors: { account?: string; device?: string } }>()
const emit = defineEmits<{ edited: [field: 'account' | 'device'] }>()
const way = defineModel<SignInWay>('way', { required: true })
const account = defineModel<string>('account', { required: true })
const domain = defineModel<string>('domain', { required: true })
const device = defineModel<string>('device', { required: true })
const { t } = useI18n()

const WAYS: readonly SignInWay[] = ['password', 'entra']
const entra = computed(() => way.value === 'entra')
/** The name an empty field stands for. */
const named = computed(() => deviceFrom(props.address))
const deviceHint = computed(() => (named.value ? t('rdp.signIn.deviceOptional', { name: named.value }) : t(props.address.trim() ? 'rdp.signIn.deviceNeeded' : 'rdp.signIn.deviceAny')))
</script>

<template>
  <fieldset class="choice-list access-entry-protocols" data-testid="connect-sign-in" :data-way="way">
    <legend>{{ t('rdp.signIn.legend') }}</legend>
    <label v-for="w in WAYS" :key="w" class="choice" data-testid="connect-sign-in-way" :data-way="w">
      <input v-model="way" type="radio" name="connect-sign-in" :value="w" @change="($event.target as HTMLInputElement).focus()" />
      <span class="choice-text"><span>{{ t(`rdp.signIn.${w}`) }}</span></span>
    </label>
  </fieldset>
  <div class="field-row">
    <FormField id="connect-account" :label="t('connect.field.account')" :hint="entra ? t('rdp.signIn.accountHint') : accountHint" :error="errors.account" error-testid="connect-account-error">
      <template #default="{ describedby, invalid }">
        <input id="connect-account" v-model="account" class="input" type="text" name="account" required autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-account" @input="emit('edited', 'account')" />
      </template>
    </FormField>
    <FormField v-if="entra" id="connect-device" :label="t('rdp.signIn.device')" :optional="Boolean(named)" :hint="deviceHint" :error="errors.device" error-testid="connect-device-error">
      <template #default="{ describedby, invalid }">
        <input id="connect-device" v-model="device" class="input" type="text" name="device-name" :required="!named" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="connect-device" @input="emit('edited', 'device')" />
      </template>
    </FormField>
    <FormField v-else id="connect-domain" :label="t('connect.field.domain')" optional>
      <template #default="{ describedby }">
        <input id="connect-domain" v-model="domain" class="input" type="text" name="domain" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" data-testid="connect-domain" />
      </template>
    </FormField>
    <slot />
  </div>
</template>
