<script setup lang="ts">
// The downloads a web session's browser keeps on the core (the person chose to keep them in the download question),
// shown under the page's controls of its tab (WebPanel.vue), one row each: the file's name and size, then what can be
// done with it now. Saving copies the file over the link to a place of this computer the person names (the save
// dialog below); the row then shows the progress with Cancel, where it was saved, or why it failed with the way on
// (Replace for a file that is already there, Try again for the rest). A saved row can be put out of sight.
//
// The list stays out of the way: nothing is shown while the session keeps no download, each row is one line that wraps
// only in a narrow window, and the list is a disclosure whose summary counts the files. It starts open when the window
// has room for it beside the page (about 36 lines of text) and folded when it has not, so the page keeps its place at
// a small window or a large text. The progress is a native <progress> (its value is read out), and the words beside it
// say the same in bytes, so nothing depends on the bar alone.
//
// The save dialog asks for the full path of the new file: the folder used last plus the file's name is filled in, with
// the name selected, so a second file goes to the same folder with one key.
import { computed, nextTick, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WebDownload } from '../api'
import { cancelTransfer, doneShare, downloadKey, downloadsOf, files, isFullPath, lastFolder, readDownloads, saveDownload, transferOf, windowsPaths } from '../files'
import { errorText, formatSize } from '../text'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ session: string; core: string | null; tabKey: number }>()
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

const asking = ref<WebDownload | null>(null)
const field = ref<HTMLInputElement | null>(null)
const path = ref('')
const invalid = ref(false)
const ids = computed(() => ({ field: `web-save-path-${props.tabKey}`, hint: `web-save-hint-${props.tabKey}`, error: `web-save-error-${props.tabKey}` }))

async function ask(d: WebDownload): Promise<void> {
  const before = savingOf(d)?.dest
  // The place used last for this file, else the folder used last with the file's name.
  path.value = before && stateOf(d) === 'exists' ? before : `${lastFolder.value}${d.name}`
  invalid.value = false
  asking.value = d
  await nextTick()
  const f = field.value
  if (f) {
    const cut = Math.max(f.value.lastIndexOf('/'), f.value.lastIndexOf('\\')) + 1
    const dot = f.value.lastIndexOf('.')
    // With a folder: the name selected, to keep or replace. Without one: the caret before the name, where the folder goes.
    if (cut > 0) f.setSelectionRange(cut, dot > cut ? dot : f.value.length)
    else f.setSelectionRange(0, 0)
  }
}

function save(): void {
  const d = asking.value
  if (!d) return
  let dest = path.value.trim()
  if (!isFullPath(dest)) {
    invalid.value = true
    field.value?.focus()
    return
  }
  // A folder alone: the file keeps its name there.
  if (/[\\/]$/.test(dest)) dest += d.name
  asking.value = null
  saveDownload(props.core, props.session, d, dest)
}
</script>

<template>
  <details v-if="rows.length" class="web-files" data-testid="web-downloads" :open="roomy">
    <summary class="web-files-title" data-testid="web-downloads-summary"><Icon name="download" />{{ t('files.downloads.title', { n: rows.length }) }}</summary>
    <ul class="web-files-list">
      <li v-for="d in rows" :key="d.id" class="web-file" data-testid="web-download" :data-id="d.id" :data-state="stateOf(d)">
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
            <button type="button" class="btn btn-sm btn-quiet" data-testid="web-download-save" aria-haspopup="dialog" @click="ask(d)">{{ t('files.downloads.saveAgain') }}</button>
            <button type="button" class="btn btn-sm btn-icon btn-quiet" data-testid="web-download-hide" :aria-label="t('files.downloads.hide', { name: d.name })" v-tip="t('files.downloads.hide', { name: d.name })" @click="hide(d)"><Icon name="x" /></button>
          </span>
        </template>
        <template v-else-if="stateOf(d) === 'exists'">
          <span class="web-file-note" data-tone="warning" role="alert" data-testid="web-download-failed" data-code="destination_exists">
            <Icon name="alert" /><span>{{ t('files.downloads.exists') }} <span class="web-file-path">{{ savingOf(d)!.dest }}</span></span>
          </span>
          <span class="web-file-end">
            <button type="button" class="btn btn-sm" data-testid="web-download-save" aria-haspopup="dialog" @click="ask(d)">{{ t('files.downloads.elsewhere') }}</button>
            <button type="button" class="btn btn-sm btn-danger" data-testid="web-download-replace" @click="replace(d)">{{ t('files.downloads.replace') }}</button>
          </span>
        </template>
        <template v-else-if="stateOf(d) === 'failed'">
          <span class="web-file-note" data-tone="danger" role="alert" data-testid="web-download-failed" :data-code="transfer(d)?.error?.code">
            <Icon name="alert" /><span>{{ failText(d) }}</span>
          </span>
          <button type="button" class="btn btn-sm web-file-end" data-testid="web-download-save" aria-haspopup="dialog" @click="ask(d)"><Icon name="refresh" />{{ t('files.tryAgain') }}</button>
        </template>
        <template v-else>
          <span v-if="stateOf(d) === 'cancelled'" class="web-file-note muted" role="status" data-testid="web-download-cancelled">{{ t('files.downloads.cancelled') }}</span>
          <button type="button" class="btn btn-sm web-file-end" data-testid="web-download-save" aria-haspopup="dialog" @click="ask(d)"><Icon name="download" />{{ t('files.downloads.save') }}</button>
        </template>
      </li>
    </ul>

    <ModalDialog v-if="asking" :key="`save:${asking.id}`" labelledby="web-save-title" describedby="web-save-text" @cancel="asking = null" @dismissed="asking = null">
      <form class="modal-body" data-testid="web-save-dialog" novalidate @submit.prevent="save()">
        <div class="modal-head">
          <Icon name="download" />
          <h2 id="web-save-title">{{ t('files.save.title') }}</h2>
        </div>
        <p class="web-prompt-origin" data-testid="web-save-name">{{ asking.name }}</p>
        <p id="web-save-text" class="field-hint">{{ t('files.save.text') }}</p>
        <div class="field">
          <label :for="ids.field">{{ t('files.save.label') }}</label>
          <input
            :id="ids.field"
            ref="field"
            v-model="path"
            class="input"
            type="text"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            autofocus
            :aria-invalid="invalid || undefined"
            :aria-describedby="invalid ? `${ids.error} ${ids.hint}` : ids.hint"
            data-testid="web-save-path"
            @input="invalid = false"
          />
          <p v-if="invalid" :id="ids.error" class="message" data-tone="danger" role="alert" data-testid="web-save-invalid"><Icon name="alert" /><span>{{ t('files.save.invalid') }}</span></p>
          <p :id="ids.hint" class="field-hint">{{ windowsPaths() ? t('files.pathHintWindows') : t('files.pathHint') }}</p>
        </div>
        <div class="actions">
          <button type="button" class="btn" data-testid="web-save-cancel" @click="asking = null">{{ t('prompt.cancel') }}</button>
          <button type="submit" class="btn btn-primary" data-testid="web-save-ok"><Icon name="download" />{{ t('files.save.ok') }}</button>
        </div>
      </form>
    </ModalDialog>
  </details>
</template>
