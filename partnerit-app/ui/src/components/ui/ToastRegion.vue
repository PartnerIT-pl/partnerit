<script setup lang="ts">
// The notifications region (ui-components/persistent-toast-notifications): one named region at the bottom end of the
// window, above the status bar, for toasts and for the security-key notices of ssh. Nothing here takes the keyboard.
// Deliberate difference from the guide: the region is a fixed element, not a `popover="manual"` in the top layer, so
// it can never be painted over the password dialog (the guide also says to keep toasts away while a modal is open).
// The announcements go through the two live regions that App.vue keeps from the start (notify.ts).
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../../api'
import { dismiss, pauseTimers, toasts } from '../../notify'
import { services } from '../../services'
import { showView } from '../../panels'
import { askerName, lookedAt, tabOfAsker } from '../../ssh-questions'
import { activate, type Tab } from '../../workspace'
import Icon from './Icon.vue'

const { t } = useI18n()
const empty = computed(() => !toasts.length && !services.prompts.notices.length)

function dismissNotice(id: number, core?: string): void {
  void api.promptNoticeDismiss(id, core).catch(() => {})
}

/** Shows the tab of the session whose ssh waits for the key (the notice stays until ssh stops waiting). */
function showTab(tab: Tab): void {
  showView(null)
  activate(tab.key)
  requestAnimationFrame(() => tab.session.focus())
}

function run(id: number, action: () => void): void {
  dismiss(id)
  action()
}

function onFocusOut(e: FocusEvent): void {
  const region = e.currentTarget as HTMLElement
  if (!region.contains(e.relatedTarget as Node | null)) pauseTimers(false)
}
</script>

<template>
  <section
    class="toasts"
    role="region"
    :aria-label="t('shell.notifications')"
    :data-empty="empty"
    data-testid="toasts"
    @mouseenter="pauseTimers(true)"
    @mouseleave="pauseTimers(false)"
    @focusin="pauseTimers(true)"
    @focusout="onFocusOut"
  >
    <div v-if="services.prompts.notices.length" class="toast-group" data-testid="prompt-notices">
      <div v-for="n in services.prompts.notices" :key="`n${n.id}`" class="toast" data-tone="info" data-testid="prompt-notice">
        <Icon name="key" />
        <div>
          <p class="toast-title">{{ t('prompt.notice') }}</p>
          <p class="prompt-text">{{ n.text }}</p>
          <!-- Who waits for the key: the tab of the session that caused it, when one is open (ssh-questions.ts). -->
          <p class="muted" data-testid="prompt-notice-from">
            {{ tabOfAsker(n) ? t('prompt.noticeFrom', { who: askerName(t, tabOfAsker(n)!), session: n.session }) : t('prompt.session', { session: n.session }) }} · {{ n.purpose }}
          </p>
          <div v-if="tabOfAsker(n) && !lookedAt(tabOfAsker(n)!)" class="actions">
            <button type="button" class="btn btn-sm" data-testid="prompt-notice-show" @click="showTab(tabOfAsker(n)!)">{{ t('prompt.toast.showTab') }}</button>
          </div>
        </div>
        <button type="button" class="btn btn-quiet btn-sm btn-icon" :aria-label="t('prompt.dismiss')" @click="dismissNotice(n.id, n.core)">
          <Icon name="x" />
        </button>
      </div>
    </div>
    <div v-for="toast in toasts" :key="toast.id" class="toast" :data-tone="toast.tone" :data-testid="toast.testid">
      <Icon :name="toast.icon" />
      <p class="toast-title">{{ toast.title }}</p>
      <button type="button" class="btn btn-quiet btn-sm btn-icon" :aria-label="t('toast.close')" @click="dismiss(toast.id)">
        <Icon name="x" />
      </button>
      <p v-if="toast.text" class="toast-text"><code v-if="toast.code">{{ toast.text }}</code><template v-else>{{ toast.text }}</template></p>
      <div v-if="toast.action" class="actions">
        <button type="button" class="btn btn-sm" :data-testid="toast.action.testid" @click="run(toast.id, toast.action.run)">
          {{ toast.action.label }}
        </button>
      </div>
    </div>
  </section>
</template>
