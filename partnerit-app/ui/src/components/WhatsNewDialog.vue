<script setup lang="ts">
// "What's new?" (job-96h4): the notes of the window's own release, as GitHub has them, opened from the status bar.
// A harmless dialog for reading (ui-components/dialog): Escape and a click outside close it, Close has the keyboard,
// and the notes scroll under the heading and the row of buttons. The body is formatted by ReleaseNotesText.ts, which
// builds elements from it and never parses it as HTML; its links and "View on GitHub" go to the person's browser.
//
// The states, each in words: reading (the window asks GitHub; it may take a moment), the notes, and four failures by
// the window's code: GitHub not reached (`offline`), no release of this version (`not_found`: a development build is
// never released), GitHub's limit of requests (`rate_limited`) and anything else (`failed`). Try again where it can
// help; the page of the release, or the list of releases, where the notes can still be read.
//
// The notes stay in English: they are GitHub's. A Polish interface says so next to the date.
import { invoke } from '@tauri-apps/api/core'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api, asApiError, type ReleaseNotes, type ReleaseNotesErrorCode } from '../api'
import { dateOnly } from '../datetime'
import { updates } from '../update-state'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'
import ModalDialog from './ui/ModalDialog.vue'
import ReleaseNotesText from './ReleaseNotesText'
import ScrollArea from './ui/ScrollArea.vue'

const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()

const RELEASES = 'https://github.com/PartnerIT-pl/partnerit/releases'
type Failure = ReleaseNotesErrorCode
const FAILURES: Failure[] = ['offline', 'not_found', 'rate_limited', 'failed']

const notes = ref<ReleaseNotes | null>(null)
const failure = ref<Failure | null>(null)
const loading = ref(true)
const closeButton = ref<HTMLButtonElement | null>(null)

const state = computed(() => (loading.value ? 'loading' : failure.value ?? 'ready'))
/** The version: the release's once read, the window's before. */
const version = computed(() => notes.value?.version.replace(/^v/, '') || updates.status?.window.version || '')
const title = computed(() => (version.value ? t('whatsNew.title', { version: version.value }) : t('whatsNew.titleNoVersion')))
const published = computed(() => (notes.value?.publishedAt ? t('whatsNew.published', { date: dateOnly(notes.value.publishedAt) }) : ''))
/** Where the notes can be read when the dialog has none: the release's page, or the list for a version not released. */
const pageUrl = computed(() => {
  if (notes.value?.url) return notes.value.url
  if (failure.value === 'not_found' || !version.value) return RELEASES
  return `${RELEASES}/tag/v${version.value}`
})
const failureText = computed(() => {
  if (failure.value === 'not_found') return version.value ? t('whatsNew.error.not_found', { version: version.value }) : t('whatsNew.error.not_foundNoVersion')
  return failure.value ? t(`whatsNew.error.${failure.value}`) : ''
})
const canRetry = computed(() => failure.value === 'offline' || failure.value === 'rate_limited' || failure.value === 'failed')

async function load(): Promise<void> {
  // Try again goes away while the notes are read: the keyboard waits on Close rather than falling to the page.
  if ((document.activeElement as HTMLElement | null)?.dataset.testid === 'whats-new-retry') closeButton.value?.focus()
  loading.value = true
  failure.value = null
  try {
    notes.value = await api.releaseNotes()
  } catch (e) {
    const code = asApiError(e).code as Failure
    failure.value = FAILURES.includes(code) ? code : 'failed'
  } finally {
    loading.value = false
  }
}
onMounted(load)

function open(url: string): void {
  void invoke('open_in_system_browser', { url }).catch(() => {})
}
const linkTip = (url: string) => t('whatsNew.linkTip', { url })
</script>

<template>
  <ModalDialog labelledby="whats-new-title" closedby="any" @cancel="emit('close')" @dismissed="emit('close')">
    <div class="modal-body whats-new" data-testid="whats-new-dialog" :data-state="state" :data-version="version || undefined">
      <div class="modal-head">
        <Icon name="gift" />
        <div class="whats-new-head">
          <h2 id="whats-new-title" data-testid="whats-new-title">{{ title }}</h2>
          <p v-if="published" class="muted" data-testid="whats-new-published">{{ published }}</p>
        </div>
      </div>

      <div v-if="state === 'loading'" role="status" data-testid="whats-new-loading">
        <LoadingState :label="t('whatsNew.loading')" :text="t('whatsNew.loading')" />
      </div>

      <p v-else-if="failure" class="message" :data-tone="failure === 'not_found' ? 'info' : 'warning'" role="status" data-testid="whats-new-failure" :data-code="failure">
        <Icon :name="failure === 'not_found' ? 'info' : 'alert'" /><span>{{ failureText }}</span>
      </p>

      <ScrollArea v-else-if="notes" :label="t('whatsNew.scroll')">
        <ReleaseNotesText v-if="notes.body.trim()" :body="notes.body" :link-tip="linkTip" @open="open" />
        <p v-else class="muted" data-testid="whats-new-empty">{{ t('whatsNew.empty') }}</p>
      </ScrollArea>

      <div class="actions">
        <button v-if="canRetry" type="button" class="btn" data-testid="whats-new-retry" @click="load"><Icon name="refresh" />{{ t('whatsNew.retry') }}</button>
        <button v-if="state !== 'loading'" v-tip="linkTip(pageUrl)" type="button" class="btn" data-testid="whats-new-github" :data-url="pageUrl" @click="open(pageUrl)">
          <Icon name="globe" />{{ failure === 'not_found' ? t('whatsNew.releases') : t('whatsNew.github') }}
        </button>
        <button ref="closeButton" type="button" class="btn" autofocus data-testid="whats-new-close" @click="emit('close')">{{ t('whatsNew.close') }}</button>
      </div>
    </div>
  </ModalDialog>
</template>
