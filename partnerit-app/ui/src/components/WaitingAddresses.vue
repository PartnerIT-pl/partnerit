<script setup lang="ts">
// The addresses of a host that wait for the person, above its ways in, where the other things to confirm are: an agent merged
// another record into the host, and nothing but its word says that the host is there. One line says why they wait, and each
// address is accepted or removed on its own. A way in at the same address keeps its own Confirm: the row says so.
import { nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { hostPart, waysOf } from '../access'
import { asApiError } from '../api'
import { reloadKb, kb } from '../kb'
import type { HostRow } from '../kb-api'
import { kbErrorText } from '../kb-text'
import { announce } from '../notify'
import { hostName } from '../registry'
import { acceptAddress, removeAddress } from '../waiting-addresses'
import ApproveButton from './ui/ApproveButton.vue'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'
import StatusBadge from './ui/StatusBadge.vue'

const props = defineProps<{ host: HostRow; addresses: string[] }>()
/** The last one is decided: this part is empty, and the keyboard needs another place. */
const emit = defineEmits<{ done: [] }>()
const { t, te } = useI18n()
const section = ref<HTMLElement | null>(null)
const busy = ref(false)
const problem = ref<string | null>(null)

/** A way in at this address waits for its own confirmation. */
const wayWaits = (address: string) =>
  waysOf(props.host.host_id).data?.entries.some((e) => e.needs_confirmation && !e.retired && hostPart(e.address ?? (e.url?.match(/^[a-z]+:\/\/([^/?#]+)/i)?.[1])) === hostPart(address)) ?? false

async function decide(address: string, accept: boolean): Promise<void> {
  if (busy.value) return
  busy.value = true
  problem.value = null
  const { host } = props
  const at = props.addresses.indexOf(address)
  try {
    await (accept ? acceptAddress : removeAddress)(host.host_id, address)
    const text = t(accept ? 'waitingAddress.accepted' : 'waitingAddress.removed', { address, host: hostName(host) })
    await reloadKb()
    if (kb.selected?.id === host.host_id) kb.status = { tone: 'info', text }
    else announce(text)
  } catch (e) {
    const err = asApiError(e)
    problem.value = kbErrorText(t, te, err)
    if (err.code === 'host_address_not_waiting') await reloadKb()
    // With no row left to say it under, the page says it.
    await nextTick()
    if (!props.addresses.length && kb.selected?.id === host.host_id) kb.status = { tone: 'danger', text: problem.value }
  } finally {
    busy.value = false
  }
  await nextTick()
  if (document.activeElement && document.activeElement !== document.body) return
  // What was pressed went with its row: on from the next one, else the one before.
  const rows = section.value?.querySelectorAll<HTMLElement>('[data-testid=waiting-address]')
  const row = rows?.[Math.min(at, rows.length - 1)]
  if (row) row.querySelector<HTMLElement>('button:not([hidden])')?.focus()
  else emit('done')
}
</script>

<template>
  <section v-if="addresses.length" ref="section" class="kb-part access" aria-labelledby="waiting-addresses-title" data-testid="waiting-addresses" :data-count="addresses.length">
    <h4 id="waiting-addresses-title" class="kb-section-title">{{ t('waitingAddress.title') }} <span class="muted">{{ addresses.length }}</span></h4>
    <p id="waiting-addresses-why">{{ t('waitingAddress.why') }}</p>
    <ul class="kb-placement-list access-list">
      <li v-for="(a, i) in addresses" :key="a" class="access-entry" data-testid="waiting-address" :data-address="a">
        <div class="access-main">
          <p class="access-line"><Icon name="globe" /><code :id="`waiting-address-${i}`" class="access-target"><PlainText :text="a" /></code></p>
          <p class="access-marks"><StatusBadge tone="warning" icon="question">{{ t('connect.mark.confirm') }}</StatusBadge></p>
          <p v-if="wayWaits(a)" class="access-meta" data-testid="waiting-address-way">{{ t('waitingAddress.way') }}</p>
        </div>
        <!-- Both wait again when the list changes: the next row comes under the pointer that has just decided. -->
        <div class="actions access-actions" role="group" :aria-labelledby="`waiting-address-${i}`">
          <ApproveButton class="btn btn-sm" :busy="busy" :after="addresses.join(' ')" aria-describedby="waiting-addresses-why" data-testid="waiting-address-accept" @approve="decide(a, true)"><Icon name="check" />{{ t('waitingAddress.accept') }}</ApproveButton>
          <ApproveButton follows class="btn btn-sm" :busy="busy" :after="addresses.join(' ')" data-testid="waiting-address-remove" @approve="decide(a, false)"><Icon name="trash" />{{ t('waitingAddress.remove') }}</ApproveButton>
        </div>
      </li>
    </ul>
    <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="waiting-address-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
  </section>
</template>
