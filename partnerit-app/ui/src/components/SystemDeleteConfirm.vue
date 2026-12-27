<script setup lang="ts">
// The question before a system is deleted for good (job-8nok, owner's decisions 2026-12-15; ui-components/dialog, the
// confirmation of a destructive action, as CoreRemoveConfirm.vue). It says plainly what goes: the system's hosts leave
// it first (those in no other system move to "Without a system"; the hosts themselves stay in the registry), then
// its knowledge base (ARCHITECTURE.md, the facts, the notes, the collection settings) and its issue database, on the
// server too, and that nothing can be undone. The person confirms by typing the system's name.
//
// A form (forms/forms): the name field has the keyboard when the dialog opens; the destructive button is
// aria-disabled (it stays focusable and is announced as unavailable) until the typed name matches exactly; Enter in the
// field deletes only then. Pressing the button before that says what is missing next to the field instead of acting.
// The copy of a system that is already deleted on the server (`deleted_on_server`) is asked about in its own words: only this core's
// records go, and the core will not attach that system again.
// Escape and Cancel close without a change; while the window works, nothing can be pressed and Escape waits.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import type { SystemDeleted, SystemRow } from '../kb-api'
import { reloadKb } from '../kb'
import { kbErrorText } from '../kb-text'
import { deleteSystem } from '../registry'
import { app, isStandalone } from '../state'
import { deleteReach } from '../system-delete'
import ApproveButton from './ui/ApproveButton.vue'
import FormField from './ui/FormField.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ system: SystemRow }>()
const emit = defineEmits<{ cancel: []; deleted: [result: SystemDeleted, others: boolean] }>()
const { t, te } = useI18n()

const typed = ref('')
const busy = ref(false)
/** Next to the field: the name does not match (pressed too early, or refused by the core). */
const nameError = ref<string | null>(null)
/** Any other refusal, under the explanation. */
const problem = ref<string | null>(null)
const field = ref<HTMLInputElement | null>(null)

const name = computed(() => props.system.name)
const matches = computed(() => typed.value.trim() === name.value)
/** Hosts the system has, and those of them that are in no other system (they become hosts without a system). */
const hostCount = computed(() => props.system.hosts.length)
const loneCount = computed(() => props.system.hosts.filter((h) => h.system_ids.length <= 1).length)
/** Only the copy of a system the server no longer has is removed. */
const copy = computed(() => Boolean(props.system.deleted_on_server))
const server = computed(() => !isStandalone() && !copy.value)
/** Whether the system goes for everyone or stays on the server for the others (system-delete.ts). */
const reach = computed(() => (server.value ? deleteReach(props.system, app.state?.account) : 'all'))
const SERVER_TEXT = { all: 'server', mine: 'othersStay', unknown: 'othersMay' } as const

function cancel(): void {
  if (!busy.value) emit('cancel')
}

function onInput(): void {
  nameError.value = null
}

async function focusField(): Promise<void> {
  await nextTick()
  field.value?.focus()
}

async function remove(): Promise<void> {
  if (busy.value) return
  problem.value = null
  if (!matches.value) {
    nameError.value = t(copy.value ? 'kb.delete.copyNotYet' : 'kb.delete.notYet', { name: name.value })
    await focusField()
    return
  }
  busy.value = true
  try {
    const result = await deleteSystem(props.system.id, typed.value.trim())
    emit('deleted', result, server.value && reach.value === 'mine')
  } catch (e) {
    const err = asApiError(e)
    busy.value = false
    if (err.code === 'system_name_mismatch') nameError.value = kbErrorText(t, te, err)
    else {
      problem.value = kbErrorText(t, te, err)
      // Deleted elsewhere meanwhile: the lists behind the dialog are read again, so closing it shows the truth.
      if (err.code === 'system_not_found') void reloadKb()
    }
    await focusField()
  }
}
</script>

<template>
  <ModalDialog labelledby="system-delete-title" describedby="system-delete-final system-delete-text" @cancel="cancel" @dismissed="cancel">
    <form class="modal-body system-delete" novalidate data-testid="system-delete" :data-system="system.id" :data-ready="matches" @submit.prevent="remove">
      <div class="modal-head">
        <Icon name="trash" />
        <h2 id="system-delete-title" data-testid="system-delete-title">{{ t(copy ? 'kb.delete.copyTitle' : 'kb.delete.title', { name }) }}</h2>
      </div>
      <!-- The explanation scrolls by itself in a small window at a large text size; the field and the buttons stay in
           view. It starts with the warning, so that is in view at any text size; a problem is shown under it. -->
      <ScrollArea :label="t('kb.delete.scroll')">
        <p id="system-delete-final" class="message" data-tone="warning" data-testid="system-delete-final"><Icon name="alert" /><span>{{ t(copy ? 'kb.delete.copyFinal' : 'kb.delete.final') }}</span></p>
        <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="system-delete-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
        <div id="system-delete-text" class="stack">
          <p>{{ copy ? t('kb.delete.copyLead') : server ? t(reach === 'mine' ? 'kb.delete.leadOthers' : 'kb.delete.leadServer') : t('kb.delete.leadLocal') }}</p>
          <ul class="system-delete-list" data-testid="system-delete-list">
            <li data-testid="system-delete-hosts" :data-hosts="hostCount" :data-lone="loneCount">
              <Icon name="server" />
              <span>
                {{ hostCount ? t('kb.delete.hosts', { n: hostCount }) : t('kb.delete.noHosts') }}
                <template v-if="hostCount">{{ loneCount ? t('kb.delete.lone', { n: loneCount }) : t('kb.delete.loneNone') }}</template>
              </span>
            </li>
            <li><Icon name="book" /><span>{{ t('kb.delete.knowledge') }}</span></li>
            <li><Icon name="list" /><span>{{ t('kb.delete.issues') }}</span></li>
            <li v-if="server" data-testid="system-delete-server" :data-reach="reach"><Icon name="cloud" /><span>{{ t(`kb.delete.${SERVER_TEXT[reach]}`) }}</span></li>
          </ul>
        </div>
      </ScrollArea>
      <FormField id="system-delete-name" :label="t('kb.delete.field', { name })" :hint="t('kb.delete.fieldHint')" :error="nameError" error-testid="system-delete-name-error">
        <template #default="{ describedby, invalid }">
          <input
            id="system-delete-name"
            ref="field"
            v-model="typed"
            class="input"
            type="text"
            name="confirm-name"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            autofocus
            :disabled="busy"
            :aria-describedby="describedby"
            :aria-invalid="invalid"
            data-testid="system-delete-name"
            @input="onInput"
          />
        </template>
      </FormField>
      <div v-if="busy" class="core-register-busy" role="status" data-testid="system-delete-busy">
        <LoadingState :label="t(copy ? 'kb.delete.copyBusy' : 'kb.delete.busy')" />
        <span>{{ t(copy ? 'kb.delete.copyBusy' : 'kb.delete.busy') }}</span>
      </div>
      <div class="actions">
        <button type="button" class="btn" :disabled="busy" data-testid="system-delete-cancel" @click="cancel">{{ t('kb.delete.cancel') }}</button>
        <ApproveButton own type="submit" class="btn btn-danger" :aria-disabled="!matches || busy" data-testid="system-delete-ok">
          <Icon name="trash" />{{ t(copy ? 'kb.delete.copyOk' : 'kb.delete.ok') }}
        </ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
