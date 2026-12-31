<script setup lang="ts">
// The file agents read about the shown item (ARCHITECTURE.md, crates/kb/src/render.rs): where it is, when it was written, and
// its text as it is. It is written for agents, in English in every language of the window, and holds what the page above
// shows; a person needs it to see what an agent was told.
import { useI18n } from 'vue-i18n'
import { kb } from '../kb'
import { when } from '../kb-text'
import { formatSize, pathParts } from '../text'
import Icon from './ui/Icon.vue'

const { t } = useI18n()
</script>

<template>
  <template v-if="kb.doc && kb.doc.exists && kb.doc.text !== null">
    <div class="kb-doc-about">
      <p class="field-hint">{{ t('kb.document.hint') }}</p>
      <p class="kb-doc-path"><span class="muted">{{ t('kb.document.file') }}</span> <code data-testid="kb-document-path"><template v-for="(part, i) in pathParts(kb.doc.path)" :key="i">{{ part }}<wbr /></template></code></p>
      <p class="muted kb-doc-time" data-testid="kb-document-time">{{ t('kb.document.generated', { time: when(kb.doc.generated_at), size: formatSize(kb.doc.bytes) }) }}</p>
    </div>
    <p v-if="kb.doc.redacted" class="message" data-tone="info" data-testid="kb-document-redacted"><Icon name="key" /><span>{{ t('kb.document.redacted', { n: kb.doc.redacted }) }}</span></p>
    <pre class="kb-source" lang="en" tabindex="0" :aria-label="t('kb.document.title')" data-testid="kb-document-text">{{ kb.doc.text }}</pre>
  </template>
  <template v-else-if="kb.doc">
    <p data-testid="kb-document-none">{{ t('kb.document.none') }}</p>
    <p class="field-hint">{{ t('kb.document.noneHint') }} <code class="kb-doc-path"><template v-for="(part, i) in pathParts(kb.doc.path)" :key="i">{{ part }}<wbr /></template></code></p>
  </template>
</template>
