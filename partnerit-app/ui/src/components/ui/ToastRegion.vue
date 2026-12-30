<script setup lang="ts">
// The notifications region (ui-components/persistent-toast-notifications): one named region at the bottom end of the
// window, above the status bar, for toasts and for the security-key notices of ssh. Nothing here takes the keyboard.
// Deliberate difference from the guide: the region is an ordinary element of the work area, not a `popover="manual"` in
// the top layer, so it can never be painted over the password dialog (the guide also says to keep toasts away while a
// modal is open). It never lies over an open side panel either: beside it, or in a narrow window under it, where the
// panel gives up the height of the region (views.css, `--toasts-size`).
// The announcements go through the two live regions that App.vue keeps from the start (notify.ts).
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../../api'
import { dismiss, pauseTimers, toasts } from '../../notify'
import { services } from '../../services'
import { showView } from '../../panels'
import { askerName, lookedAt, tabOfAsker } from '../../ssh-questions'
import { activate, type Tab } from '../../workspace'
import Icon from './Icon.vue'
import PlainText from './PlainText.vue'

const { t } = useI18n()
const empty = computed(() => !toasts.length && !services.prompts.notices.length)

const region = ref<HTMLElement | null>(null)
let sizes: ResizeObserver | null = null

/** The panel learns the region's height; a control of the panel that had the keyboard in view keeps both. */
function measure(): void {
  const shell = region.value?.closest<HTMLElement>('.shell')
  if (!shell) return
  const focus = document.activeElement
  const panel = focus?.closest('.side-panel')
  const below = (edge: 'top' | 'bottom') => focus!.getBoundingClientRect()[edge] > panel!.getBoundingClientRect().bottom
  const seen = panel && !below('top')
  shell.style.setProperty('--toasts-size', `${region.value!.offsetHeight}px`)
  shell.dataset.toasts = String(region.value!.offsetHeight > 0)
  if (seen && below('bottom')) focus!.scrollIntoView({ block: 'nearest' })
}

onMounted(() => {
  if (typeof ResizeObserver !== 'function') return
  sizes = new ResizeObserver(measure)
  sizes.observe(region.value!)
})
onBeforeUnmount(() => sizes?.disconnect())

// Where the region scrolls, the notification that has just come is the one in view.
watch(
  () => [services.prompts.notices.length, toasts.length],
  ([notices, others], [noticesBefore, othersBefore]) => {
    const e = region.value
    if (e && others > othersBefore) e.scrollTop = e.scrollHeight
    else if (e && notices > noticesBefore) e.scrollTop = 0
  },
  { flush: 'post' },
)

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
    ref="region"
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
          <p class="prompt-text"><PlainText :text="n.text" lines /></p>
          <!-- Who waits for the key: the tab of the session that caused it, when one is open (ssh-questions.ts). -->
          <p class="muted" data-testid="prompt-notice-from">
            {{ tabOfAsker(n) ? t('prompt.noticeFrom', { who: askerName(t, tabOfAsker(n)!), session: n.session }) : t('prompt.session', { session: n.session }) }} · <PlainText :text="n.purpose" />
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
      <p class="toast-title"><PlainText :text="toast.title" /></p>
      <button type="button" class="btn btn-quiet btn-sm btn-icon" :aria-label="t('toast.close')" @click="dismiss(toast.id)">
        <Icon name="x" />
      </button>
      <p v-if="toast.text" class="toast-text"><code v-if="toast.code"><PlainText :text="toast.text" /></code><PlainText v-else :text="toast.text" /></p>
      <p v-if="toast.from" class="toast-from" data-testid="toast-from"><PlainText :text="toast.from" /></p>
      <ul v-if="toast.items?.length" class="toast-items" role="list">
        <li v-for="(item, i) in toast.items" :key="i">
          <span v-if="item.text"><PlainText :text="item.text" /></span>
          <code v-if="item.code"><PlainText :text="item.code" /></code>
        </li>
        <li v-if="toast.more">{{ toast.more }}</li>
      </ul>
      <div v-if="toast.action" class="actions">
        <button type="button" class="btn btn-sm" :data-testid="toast.action.testid" @click="run(toast.id, toast.action.run)">
          {{ toast.action.label }}
        </button>
      </div>
    </div>
  </section>
</template>
