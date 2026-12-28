<script setup lang="ts">
// The settings of the application, as a dialog. It opens from the Menu of the workspace's top bar and from the work mode
// in its status bar, and from the login screen, where a user who chose the server
// mode without having a server would otherwise be stuck.
//
// Its first setting is the work mode: a plain group of two radio buttons (forms/forms) that shows the mode in force.
// Choosing the other one changes nothing yet: "Change the mode…" asks for confirmation first (WorkModeConfirm.vue), and
// Cancel there puts the choice back on the mode in force. While the choice is the mode in force the button stays
// focusable and says why it does nothing (as "Send now" does in the synchronisation panel). When the environment
// variable PARTNERIT_WORK_MODE pins the mode, the group is disabled, there is no button, and a note says who set it.
// While the confirmation is open the settings stay open under it but are not painted: one question is on screen, not
// two dialogs one over the other.
//
// Then the PartnerIT cores the window links (CoresSetting.vue): the list, the core in use, adding and removing.
//
// Then the operating system's notifications that a command waits for approval: a switch like the theme's below. The value
// is read when the settings open (nothing reports a change), and the section waits for it, so that the switch never shows
// a state it does not have. The line under it says where to look when no notification comes, which PartnerIT cannot see.
//
// The last setting, shown only where the window found an Omarchy desktop, is following its theme: a switch (forms/
// switch: a native checkbox with the `switch` attribute, `role="switch"` where the WebView does not know it) that takes
// effect at once, with a line under it that says what the window shows now (desktop-theme.ts, `inForce`).
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ApprovalNotifications, type WorkMode } from '../api'
import { desktopTheme, setDesktopThemeEnabled, themeTitle } from '../desktop-theme'
import { WORK_MODES } from '../mode'
import { app } from '../state'
import { errorText } from '../text'
import CoresSetting from './CoresSetting.vue'
import WorkModeConfirm from './WorkModeConfirm.vue'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const emit = defineEmits<{ close: [] }>()
const { t, te } = useI18n()

const work = computed(() => app.state!.work_mode)
const selected = ref<WorkMode | null>(work.value.value)
const asking = ref<WorkMode | null>(null)
/** A question of the cores' setting (add, remove) is open over the settings. */
const coresUnder = ref(false)
const changed = computed(() => selected.value !== null && selected.value !== work.value.value)
const group = ref<HTMLElement | null>(null)

const envError = computed(() => (work.value.error ? errorText(t, te, { code: work.value.error }) : null))

function submit(): void {
  if (work.value.editable && changed.value) asking.value = selected.value
}

/** The setting in force; `null` until it has been read. */
const notifications = ref<ApprovalNotifications | null>(null)
const notificationsError = ref<string | null>(null)

onMounted(async () => {
  try {
    notifications.value = await api.approvalNotifications()
  } catch (err) {
    notificationsError.value = errorText(t, te, asApiError(err))
  }
})

async function toggleNotifications(e: Event): Promise<void> {
  const input = e.target as HTMLInputElement
  const value = input.checked ? 'on' : 'off'
  notificationsError.value = null
  try {
    await api.approvalNotificationsSet(value)
    notifications.value = value
  } catch (err) {
    // The switch shows the state in force again.
    input.checked = notifications.value === 'on'
    notificationsError.value = errorText(t, te, asApiError(err))
  }
}

const themeError = ref<string | null>(null)
/** What the line under the switch says: what the window shows now, and why when it is not the theme. */
const themeState = computed(() => {
  const name = themeTitle(desktopTheme.palette)
  if (!desktopTheme.settings.enabled) return t('settings.theme.off')
  switch (desktopTheme.inForce) {
    case 'theme':
      return name ? t('settings.theme.inUse', { name }) : t('settings.theme.inUseUnnamed')
    case 'forced':
      return t('settings.theme.forced')
    case 'unreadable':
      return t('settings.theme.unreadable')
    default:
      return t('settings.theme.missing')
  }
})

async function toggleTheme(e: Event): Promise<void> {
  const input = e.target as HTMLInputElement
  themeError.value = null
  try {
    await setDesktopThemeEnabled(input.checked)
  } catch (err) {
    // The switch shows the state in force again.
    input.checked = desktopTheme.settings.enabled
    themeError.value = errorText(t, te, asApiError(err))
  }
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
  <ModalDialog labelledby="settings-title" closedby="any" :class="{ 'modal-under': asking || coresUnder }" @cancel="emit('close')" @dismissed="emit('close')">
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
          <Icon name="lock" /><span>{{ work.source === 'core' ? t('settings.mode.pinnedCore') : t('settings.mode.pinned') }}</span>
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
      <CoresSetting @under="coresUnder = $event" />
      <section v-if="notifications || notificationsError" class="setting" data-testid="notifications-setting" :data-value="notifications" aria-labelledby="notifications-legend">
        <h3 id="notifications-legend" class="setting-legend">{{ t('settings.notifications.legend') }}</h3>
        <template v-if="notifications">
          <div class="setting-choice">
            <label class="choice setting-switch">
              <input
                type="checkbox"
                switch
                role="switch"
                :checked="notifications === 'on'"
                aria-describedby="notifications-hint notifications-state"
                data-testid="notifications-switch"
                @change="toggleNotifications"
              />
              <span>{{ t('settings.notifications.approvals') }}</span>
            </label>
            <p id="notifications-hint" class="field-hint">{{ t('settings.notifications.hint') }}</p>
          </div>
          <p id="notifications-state" class="setting-state" data-testid="notifications-state">{{ t(`settings.notifications.${notifications}`) }}</p>
        </template>
        <p v-if="notificationsError" class="message" data-tone="danger" role="alert" data-testid="notifications-error"><Icon name="alert" /><span>{{ notificationsError }}</span></p>
      </section>
      <section v-if="desktopTheme.settings.detected" class="setting" data-testid="desktop-theme-setting" :data-enabled="desktopTheme.settings.enabled" :data-in-force="desktopTheme.inForce" aria-labelledby="desktop-theme-legend">
        <h3 id="desktop-theme-legend" class="setting-legend">{{ t('settings.theme.legend') }}</h3>
        <div class="setting-choice">
          <label class="choice setting-switch">
            <input
              type="checkbox"
              switch
              role="switch"
              :checked="desktopTheme.settings.enabled"
              aria-describedby="desktop-theme-hint desktop-theme-state"
              data-testid="desktop-theme-switch"
              @change="toggleTheme"
            />
            <span>{{ t('settings.theme.follow') }}</span>
          </label>
          <p id="desktop-theme-hint" class="field-hint">{{ t('settings.theme.hint') }}</p>
        </div>
        <p id="desktop-theme-state" class="setting-state" data-testid="desktop-theme-state">{{ themeState }}</p>
        <p v-if="themeError" class="message" data-tone="danger" role="alert" data-testid="desktop-theme-error"><Icon name="alert" /><span>{{ themeError }}</span></p>
      </section>
    </div>
  </ModalDialog>
  <WorkModeConfirm v-if="asking" :key="asking" :mode="asking" @cancel="cancelled" />
</template>
