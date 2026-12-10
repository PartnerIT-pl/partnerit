<script setup lang="ts">
// The settings of the application, as a dialog. It opens from the account menu of the workspace (in the standalone
// mode: from the menu that stands in the account's place) and from the login screen, where a user who chose the server
// mode without having a server would otherwise be stuck.
//
// Its first setting is the work mode: a plain group of two radio buttons (forms/forms) that shows the mode in force.
// Choosing the other one changes nothing yet: "Change the mode…" asks for confirmation first (WorkModeConfirm.vue), and
// Cancel there puts the choice back on the mode in force. While the choice is the mode in force the button stays
// focusable and says why it does nothing (as "Send now" does in the synchronisation panel). When the environment
// variable PARTNERIT_WORK_MODE pins the mode, the group is disabled, there is no button, and a note says who set it.
// While the confirmation is open the settings stay open under it but are not painted: one question is on screen, not
// two dialogs one over the other.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WorkMode } from '../api'
import { WORK_MODES } from '../mode'
import { app } from '../state'
import { errorText } from '../text'
import WorkModeConfirm from './WorkModeConfirm.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const emit = defineEmits<{ close: [] }>()
const { t, te } = useI18n()

const work = computed(() => app.state!.work_mode)
const selected = ref<WorkMode | null>(work.value.value)
const asking = ref<WorkMode | null>(null)
const changed = computed(() => selected.value !== null && selected.value !== work.value.value)
const group = ref<HTMLElement | null>(null)

const envError = computed(() => (work.value.error ? errorText(t, te, { code: work.value.error }) : null))

function submit(): void {
  if (work.value.editable && changed.value) asking.value = selected.value
}

/** Cancel changes nothing: the group shows the mode in force again, and the keyboard is on it. */
async function cancelled(): Promise<void> {
  asking.value = null
  selected.value = work.value.value
  await nextTick()
  group.value?.querySelector<HTMLInputElement>('input[type=radio]:checked')?.focus()
}
</script>

<template>
  <ModalDialog labelledby="settings-title" closedby="any" :class="{ 'modal-under': asking }" @cancel="emit('close')" @dismissed="emit('close')">
    <div class="modal-body" data-testid="settings-dialog">
      <div class="modal-head">
        <Icon name="sliders" />
        <h2 id="settings-title">{{ t('settings.title') }}</h2>
        <button type="button" class="btn btn-quiet btn-sm" data-testid="settings-close" @click="emit('close')">
          <Icon name="x" />{{ t('settings.close') }}
        </button>
      </div>
      <form v-if="work.value" class="setting" novalidate data-testid="work-mode-setting" :data-mode="work.value" :data-editable="work.editable" @submit.prevent="submit">
        <fieldset ref="group" class="setting-set" :disabled="!work.editable" aria-describedby="work-mode-note">
          <legend>{{ t('settings.mode.legend') }}</legend>
          <div v-for="m in WORK_MODES" :key="m" class="setting-choice">
            <label class="choice">
              <input
                v-model="selected"
                type="radio"
                name="work-mode-setting"
                :value="m"
                :autofocus="m === work.value"
                :aria-describedby="`work-mode-${m}-hint`"
                :data-testid="`work-mode-${m}`"
              />
              <span>{{ t(`mode.name.${m}`) }}</span>
              <span v-if="m === work.value" class="badge" data-testid="work-mode-in-use">{{ t('settings.mode.inUse') }}</span>
            </label>
            <p :id="`work-mode-${m}-hint`" class="field-hint">{{ t(`settings.mode.hint.${m}`) }}</p>
          </div>
        </fieldset>
        <p v-if="!work.editable" id="work-mode-note" class="message" data-tone="info" data-testid="work-mode-pinned">
          <Icon name="lock" /><span>{{ t('settings.mode.pinned') }}</span>
        </p>
        <template v-else>
          <p id="work-mode-note" class="field-hint" data-testid="work-mode-note">{{ changed ? t('settings.mode.willRestart') : t('settings.mode.same') }}</p>
          <div class="actions">
            <button type="submit" class="btn" :aria-disabled="!changed" aria-describedby="work-mode-note" aria-haspopup="dialog" data-testid="work-mode-change">
              {{ t('settings.mode.change') }}
            </button>
          </div>
        </template>
        <p v-if="envError" class="quiet-note" data-testid="work-mode-env-error"><Icon name="info" /><span>{{ envError }}</span></p>
      </form>
    </div>
  </ModalDialog>
  <WorkModeConfirm v-if="asking" :key="asking" :mode="asking" @cancel="cancelled" />
</template>
