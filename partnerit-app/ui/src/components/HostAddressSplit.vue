<script setup lang="ts">
// "An address is another machine": a clone that kept the name and the key of its original looks like one host reached at
// two addresses. The person says which address is the other machine; it becomes a host of its own. The question before
// doing it is this dialog: the address is chosen here, nothing is chosen in advance, and it says what moves and what stays.
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { splitHostAddress } from '../host-questions'
import type { HostRow } from '../kb-api'
import { kbErrorText } from '../kb-text'
import { hostName } from '../registry'
import { addressWaits } from '../waiting-addresses'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ host: HostRow }>()
const emit = defineEmits<{ cancel: []; split: [hostId: string, address: string] }>()
const { t, te } = useI18n()
const address = ref('')
const missing = ref(false)
const busy = ref(false)
const problem = ref<string | null>(null)
const first = ref<HTMLInputElement[]>([])

async function split(): Promise<void> {
  if (busy.value) return
  missing.value = !address.value
  if (missing.value) return first.value[0]?.focus()
  busy.value = true
  problem.value = null
  try {
    const made = await splitHostAddress(props.host.host_id, address.value)
    emit('split', made.host_id, made.address)
  } catch (e) {
    problem.value = kbErrorText(t, te, asApiError(e))
    busy.value = false
  }
}
</script>

<template>
  <ModalDialog labelledby="address-split-title" describedby="address-split-text" @cancel="!busy && emit('cancel')" @dismissed="!busy && emit('cancel')">
    <form class="modal-body" novalidate data-testid="address-split" :data-host="host.host_id" @submit.prevent="split()">
      <div class="modal-head">
        <Icon name="server" />
        <h2 id="address-split-title">{{ t('addressSplit.title', { name: hostName(host) }) }}</h2>
      </div>
      <ScrollArea :label="t('addressSplit.title', { name: hostName(host) })">
        <p id="address-split-text">{{ t('addressSplit.text') }}</p>
        <fieldset class="choice-list" :aria-describedby="missing ? 'address-split-missing' : undefined">
          <legend>{{ t('addressSplit.which') }}</legend>
          <label v-for="(a, i) in host.addresses" :key="a" class="choice" data-testid="address-split-address">
            <input ref="first" v-model="address" type="radio" name="address-split" :value="a" :autofocus="i === 0" @change="missing = false" />
            <span class="choice-text"><span class="mono">{{ a }}</span><span v-if="addressWaits(host, a)" class="muted choice-detail">{{ t('waitingAddress.detail') }}</span></span>
          </label>
        </fieldset>
        <p v-if="missing" id="address-split-missing" class="field-error" role="alert"><Icon name="alert" />{{ t('addressSplit.choose') }}</p>
        <p>{{ t('addressSplit.after') }}</p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="address-split-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      </ScrollArea>
      <div class="actions">
        <button type="button" class="btn" :disabled="busy" @click="emit('cancel')">{{ t('kb.delete.cancel') }}</button>
        <ApproveButton own type="submit" class="btn btn-primary" :aria-disabled="busy" data-testid="address-split-ok">{{ t('addressSplit.ok') }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
