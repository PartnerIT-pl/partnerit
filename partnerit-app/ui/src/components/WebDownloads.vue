<script setup lang="ts">
// The downloads a web session's browser keeps on the core (the person chose to keep them in the download question),
// shown under the page's controls of its tab (WebPanel.vue), one row each: the file's name and size, then what can be
// done with it now. Saving copies the file over the link to a place of this computer the person chooses in the
// system's save dialog (dialogs.ts); the row then shows the progress with Cancel, where it was saved, or why it failed with the way on
// (Replace for a file that is already there, Try again for the rest). A saved row can be put out of sight.
//
// The list stays out of the way: nothing is shown while the session keeps no download, each row is one line that wraps
// only in a narrow window, and the list is a disclosure whose summary counts the files. It starts open when the window
// has room for it beside the page (about 36 lines of text) and folded when it has not, so the page keeps its place at
// a small window or a large text. The progress is a native <progress> (its value is read out), and the words beside it
// say the same in bytes, so nothing depends on the bar alone.
//
// The save dialog starts in the folder used last with the file's name, so a second file goes to the same folder with
// one key. The system's dialog asks before a file that is already there is chosen, so the copy may write over it;
// "Replace" stays for a file that appeared after the dialog closed. A dialog the person cancels changes nothing, and
// the keyboard stays on the row's button. Once the saving starts the row's buttons change with its state, so the
// keyboard goes to the row itself, which stays.
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type WebDownload } from '../api'
import { pickSavePath } from '../dialogs'
import { cancelTransfer, doneShare, downloadKey, downloadsOf, files, lastFolder, readDownloads, saveDownload, transferOf } from '../files'
import { errorText, formatSize } from '../text'
import Icon from './ui/Icon.vue'

const props = defineProps<{ session: string; core: string | null }>()
const { t, te } = useI18n()
/** Open at the start when the window is at least 36 lines of text tall. */
const roomy = window.innerHeight / (parseFloat(getComputedStyle(document.documentElement).fontSize) || 16) >= 36

onMounted(() => void readDownloads(props.session, props.core))

const keyOf = (d: WebDownload) => downloadKey(props.core, props.session, d.id)
const rows = computed(() => downloadsOf(props.core, props.session).filter((d) => !files.hidden.includes(keyOf(d))))
const savingOf = (d: WebDownload) => files.saving[keyOf(d)]
const transfer = (d: WebDownload) => {
  const s = savingOf(d)
  return s ? transferOf(props.core, s.transfer) : undefined
}
/** What the row offers now. */
function stateOf(d: WebDownload): 'idle' | 'running' | 'done' | 'exists' | 'failed' | 'cancelled' {
  const x = transfer(d)
  if (!x) return 'idle'
  if (x.state === 'failed') return x.error?.code === 'destination_exists' ? 'exists' : 'failed'
  return x.state
}
const sizeText = (d: WebDownload) => (d.size > 0 ? formatSize(d.size) : '')
function progressText(d: WebDownload): string {
  const x = transfer(d)
  if (!x) return ''
  return x.size > 0 ? t('files.progress', { sent: formatSize(x.sent), size: formatSize(x.size) }) : t('files.progressUnknown', { sent: formatSize(x.sent) })
}
const failText = (d: WebDownload) => {
  const x = transfer(d)
  return x?.error ? errorText(t, te, x.error) : ''
}

const cancel = (d: WebDownload) => {
  const s = savingOf(d)
  if (s) void cancelTransfer(props.core, s.transfer)
}
const replace = (d: WebDownload) => {
  const s = savingOf(d)
  if (s) saveDownload(props.core, props.session, d, s.dest, true)
}
const hide = (d: WebDownload) => {
  files.hidden = [...files.hidden, keyOf(d)]
}

// ---- the save dialog

const list = ref<HTMLElement | null>(null)
/** The download whose save dialog is open: its button does nothing meanwhile. */
const asking = ref<string | null>(null)
/** Why the system's dialog could not open, on the row it was asked for. */
const dialogFailed = ref<{ id: string; text: string } | null>(null)

async function ask(d: WebDownload): Promise<void> {
  if (asking.value) return
  asking.value = d.id
  dialogFailed.value = null
  const before = savingOf(d)?.dest
  try {
    // The place used last for this file, else the folder used last with the file's name.
    const dest = await pickSavePath(before && stateOf(d) === 'exists' ? before : `${lastFolder.value}${d.name}`, t('files.save.title', { name: d.name }))
    if (dest) {
      saveDownload(props.core, props.session, d, dest, true)
      await nextTick()
      list.value?.querySelector<HTMLElement>(`[data-testid=web-download][data-id="${CSS.escape(d.id)}"]`)?.focus()
    }
  } catch (e) {
    dialogFailed.value = { id: d.id, text: errorText(t, te, asApiError(e)) }
  } finally {
    asking.value = null
  }
}
</script>

<template>
  <details v-if="rows.length" class="web-files" data-testid="web-downloads" :open="roomy">
    <summary class="web-files-title" data-testid="web-downloads-summary"><Icon name="download" />{{ t('files.downloads.title', { n: rows.length }) }}</summary>
    <ul ref="list" class="web-files-list">
      <li v-for="d in rows" :key="d.id" class="web-file" tabindex="-1" data-testid="web-download" :data-id="d.id" :data-state="stateOf(d)">
        <span class="web-file-name">
          <Icon name="file" /><span class="web-file-title" data-testid="web-download-name">{{ d.name }}</span>
          <span v-if="sizeText(d)" class="muted">{{ sizeText(d) }}</span>
        </span>
        <template v-if="stateOf(d) === 'running'">
          <span class="web-file-progress">
            <progress
              class="transfer-bar"
              max="1"
              :value="doneShare(transfer(d)!) ?? undefined"
              :aria-label="t('files.downloads.saving', { name: d.name })"
              data-testid="web-download-progress"
            ></progress>
            <span class="muted" aria-hidden="true">{{ progressText(d) }}</span>
          </span>
          <button type="button" class="btn btn-sm web-file-end" data-testid="web-download-cancel" @click="cancel(d)"><Icon name="x" />{{ t('files.cancel') }}</button>
        </template>
        <template v-else-if="stateOf(d) === 'done'">
          <span class="web-file-note" role="status" data-testid="web-download-saved">
            <Icon name="check" class="web-file-ok" /><span>{{ t('files.downloads.saved') }} <span class="web-file-path">{{ savingOf(d)!.dest }}</span></span>
          </span>
          <span class="web-file-end">
            <button type="button" class="btn btn-sm btn-quiet" data-testid="web-download-save" :aria-disabled="asking === d.id || undefined" aria-haspopup="dialog" @click="ask(d)">{{ t('files.downloads.saveAgain') }}</button>
            <button type="button" class="btn btn-sm btn-icon btn-quiet" data-testid="web-download-hide" :aria-label="t('files.downloads.hide', { name: d.name })" v-tip="t('files.downloads.hide', { name: d.name })" @click="hide(d)"><Icon name="x" /></button>
          </span>
        </template>
        <template v-else-if="stateOf(d) === 'exists'">
          <span class="web-file-note" data-tone="warning" role="alert" data-testid="web-download-failed" data-code="destination_exists">
            <Icon name="alert" /><span>{{ t('files.downloads.exists') }} <span class="web-file-path">{{ savingOf(d)!.dest }}</span></span>
          </span>
          <span class="web-file-end">
            <button type="button" class="btn btn-sm" data-testid="web-download-save" :aria-disabled="asking === d.id || undefined" aria-haspopup="dialog" @click="ask(d)">{{ t('files.downloads.elsewhere') }}</button>
            <button type="button" class="btn btn-sm btn-danger" data-testid="web-download-replace" @click="replace(d)">{{ t('files.downloads.replace') }}</button>
          </span>
        </template>
        <template v-else-if="stateOf(d) === 'failed'">
          <span class="web-file-note" data-tone="danger" role="alert" data-testid="web-download-failed" :data-code="transfer(d)?.error?.code">
            <Icon name="alert" /><span>{{ failText(d) }}</span>
          </span>
          <button type="button" class="btn btn-sm web-file-end" data-testid="web-download-save" :aria-disabled="asking === d.id || undefined" aria-haspopup="dialog" @click="ask(d)"><Icon name="refresh" />{{ t('files.tryAgain') }}</button>
        </template>
        <template v-else>
          <span v-if="stateOf(d) === 'cancelled'" class="web-file-note muted" role="status" data-testid="web-download-cancelled">{{ t('files.downloads.cancelled') }}</span>
          <button type="button" class="btn btn-sm web-file-end" data-testid="web-download-save" :aria-disabled="asking === d.id || undefined" aria-haspopup="dialog" @click="ask(d)"><Icon name="download" />{{ t('files.downloads.save') }}</button>
        </template>
        <p v-if="dialogFailed?.id === d.id" class="web-file-note web-file-dialog-failed" data-tone="danger" role="alert" data-testid="web-download-dialog-failed"><Icon name="alert" /><span>{{ dialogFailed.text }}</span></p>
      </li>
    </ul>

  </details>
</template>
