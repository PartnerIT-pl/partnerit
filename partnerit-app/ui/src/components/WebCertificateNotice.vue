<script setup lang="ts">
// Why the page of a web session was not opened: its certificate was not accepted (`certificate_refused` of the session's
// row; job-grqo). The panel stayed empty before, and only the agent read the reason. It says which address it was, why,
// and what the person can do; "Try again" only where trying again asks, or reads the certificate, again.
//   - An empty tab (`about:blank`, measured: a refused load leaves the tab at the address it had): the notice stands
//     where the page would be, in the window's own message box on the window's surface, and the tab scrolls when it does
//     not fit. The picture under it is empty, so it leaves the Tab order and the keyboard sent to it goes to the notice.
//   - The page before is still shown: a line above it, like the page's script dialog, so nothing of the page is hidden,
//     and the keyboard stays where it is.
// A page that keeps retrying takes the field away and brings it back: the notice stays for a while without it, unless the
// tab shows another page, and a screen reader hears the same reason once, and again only after the person tried again.
import { computed, nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WebCertificateRefused, WebPage } from '../api'
import { keysOf } from '../keyboard'
import { services } from '../services'
import Icon from './ui/Icon.vue'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{
  page: WebPage | null
  /** The session and its core, to know whether a question about its certificate is open. */
  session: string
  core: string | null
  control: 'user' | 'agent' | 'none'
  /** Where the page is drawn. */
  stage: HTMLElement | null
  /** Opens the address again; false when that was refused (the panel says why). */
  again: (url: string) => Promise<boolean>
}>()
const { t } = useI18n()
const id = useId()

const REASONS = ['timeout', 'no_window', 'unreadable', 'refused', 'differs']
const AGAIN = ['timeout', 'no_window', 'unreadable']
/** How long the notice outlasts its field. An empty tab has nothing else to show, and reading a certificate again takes the core
 *  up to 8 s, twice; above a page a line that is no longer true is worse than one that comes back. */
const HOLD_EMPTY = 20_000
const HOLD_PAGE = 3000
/** After the person's own try: only until the row that says how it went has come. */
const HOLD_TRIED = 1000

const current = computed(() => props.page?.tabs.find((x) => x.current))
const at = computed(() => current.value?.url ?? props.page?.url ?? '')
const empty = computed(() => !at.value || at.value === 'about:blank')

const shown = ref<{ about: WebCertificateRefused; tab: string; at: string } | null>(null)
const trying = ref(false)
let timer = 0
function hold(ms: number): void {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => (shown.value = null), ms)
}
watch(
  () => [props.page?.certificate_refused ?? null, current.value?.tab ?? '', at.value] as const,
  ([about, tab, url]) => {
    if (about) {
      window.clearTimeout(timer)
      timer = 0
      shown.value = { about, tab, at: url }
    } else if (shown.value && (shown.value.tab !== tab || shown.value.at !== url)) {
      window.clearTimeout(timer)
      timer = 0
      shown.value = null
    } else if (shown.value && !timer && !trying.value) hold(empty.value ? HOLD_EMPTY : HOLD_PAGE)
  },
  { immediate: true },
)

const covers = computed(() => Boolean(shown.value && empty.value && props.stage))
const reason = computed(() => (shown.value && REASONS.includes(shown.value.about.reason) ? shown.value.about.reason : 'other'))
/** The question about the other certificate waits: a yes to it helps, and no new session is needed. */
const asked = computed(() => services.webPrompts.some((q) => q.kind === 'certificate' && q.session === props.session && (q.core ?? null) === props.core))
const title = computed(() => t(reason.value === 'differs' ? 'web.certificate.titleDiffers' : 'web.certificate.title'))
const next = computed(() => {
  if (AGAIN.includes(reason.value)) return t(reason.value === 'unreadable' ? 'web.certificate.next.unreadable' : 'web.certificate.next.again')
  if (reason.value === 'differs' && asked.value) return t('web.certificate.next.asked')
  return reason.value === 'other' ? '' : t('web.certificate.next.session')
})
const mayTry = computed(() => AGAIN.includes(reason.value))

async function tryAgain(): Promise<void> {
  if (trying.value || !shown.value || props.control !== 'user') return
  trying.value = true
  said.value = t('web.certificate.trying')
  const ok = await props.again(shown.value.about.url)
  trying.value = false
  if (shown.value && !props.page?.certificate_refused) hold(HOLD_TRIED)
  said.value = ''
  await nextTick()
  if (ok) say()
}

// ---- what a screen reader hears

const said = ref('')
const say = (): void => void (said.value = shown.value ? [title.value, shown.value.about.url, t(`web.certificate.why.${reason.value}`), next.value].filter(Boolean).join(' ') : '')
watch(
  () => shown.value && [shown.value.tab, shown.value.about.origin, reason.value].join(' '),
  () => !trying.value && say(),
  { immediate: true },
)

// ---- the keyboard, while the notice stands in place of the page

const box = ref<HTMLElement | null>(null)
const picture = (): HTMLElement | null => props.stage?.querySelector<HTMLElement>('.desktop-canvas') ?? null
/** The notice reads itself out when it gets the keyboard, so the live region keeps quiet. */
function toNotice(): void {
  if (!box.value) return
  said.value = ''
  box.value.focus({ preventScroll: true })
  // Higher than the tab in a short window at large text: read from its title, not from its middle.
  box.value.scrollIntoView({ block: 'start' })
}
let covered: HTMLElement | null = null
function uncover(): void {
  covered?.removeEventListener('focus', toNotice)
  covered?.setAttribute('tabindex', '0')
  covered?.removeAttribute('aria-hidden')
  covered = null
}
let hadKeyboard = false
// Before the notice leaves the page, whether it has the keyboard; after it, the picture gets it back.
watch(covers, () => (hadKeyboard = Boolean(box.value?.contains(document.activeElement))), { flush: 'pre' })
watch(
  covers,
  (now) => {
    const canvas = covered ?? picture()
    uncover()
    if (now && canvas) {
      covered = canvas
      canvas.setAttribute('tabindex', '-1')
      canvas.setAttribute('aria-hidden', 'true')
      canvas.addEventListener('focus', toNotice)
      if (document.activeElement === canvas) toNotice()
    } else if (hadKeyboard) canvas?.focus({ preventScroll: true })
  },
  { flush: 'post', immediate: true },
)
onBeforeUnmount(() => {
  window.clearTimeout(timer)
  uncover()
})
</script>

<template>
  <span class="visually-hidden" role="status" data-testid="web-certificate-said">{{ said }}</span>
  <Teleport v-if="shown" :to="stage" :disabled="!covers">
    <div :class="{ 'web-certificate': covers }">
      <div
        ref="box"
        :class="covers ? 'message' : 'web-strip'"
        :data-tone="reason === 'differs' ? 'danger' : 'warning'"
        role="group"
        :tabindex="covers ? -1 : undefined"
        :aria-labelledby="`${id}-title`"
        :aria-describedby="`${id}-text`"
        data-testid="web-certificate"
        :data-reason="reason"
        :data-place="covers ? 'page' : 'above'"
      >
        <Icon name="alert" />
        <div class="web-certificate-text">
          <strong :id="`${id}-title`">{{ title }}</strong>
          <div :id="`${id}-text`" class="web-certificate-text">
            <p class="web-certificate-url" data-testid="web-certificate-url"><PlainText :text="shown.about.url" /></p>
            <p>{{ t(`web.certificate.why.${reason}`) }}</p>
            <p v-if="next"><template v-if="mayTry && control === 'agent'"><span data-testid="web-certificate-take">{{ t('web.certificate.take', { take: keysOf('desktopControl') }) }}</span>{{ ' ' }}</template>{{ next }}</p>
            <p v-if="!covers" class="muted">{{ t('web.certificate.before') }}</p>
          </div>
          <button v-if="mayTry && control === 'user' && covers" type="button" class="btn btn-sm" data-testid="web-certificate-again" :aria-disabled="trying" @click="tryAgain()">
            <Icon name="refresh" />{{ t(trying ? 'web.certificate.trying' : 'web.certificate.again') }}
          </button>
          <p class="muted web-certificate-code">{{ t('web.certificate.code') }} <code data-testid="web-certificate-code">{{ shown.about.error }}</code></p>
        </div>
        <button v-if="mayTry && control === 'user' && !covers" type="button" class="btn btn-sm web-strip-end" data-testid="web-certificate-again" :aria-disabled="trying" @click="tryAgain()">
          <Icon name="refresh" />{{ t(trying ? 'web.certificate.trying' : 'web.certificate.again') }}
        </button>
      </div>
    </div>
  </Teleport>
</template>
