<script setup lang="ts">
// The two long descriptions of the shown item (KbView.vue), as tabs (ui-components/tabs: selection follows focus): the
// generated document, and the facts as data (KbFacts.vue: the agents' facts beside the collected ones, conflicts
// marked; the tab counts them, so a conflict is found without opening it).
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { kb, KB_TABS, type KbTab } from '../kb'
import { kbErrorText, when } from '../kb-text'
import { useRoving } from '../roving'
import { formatSize, pathParts } from '../text'
import KbFacts from './KbFacts.vue'
import KbMarkdown from './KbMarkdown'
import EmptyState from './ui/EmptyState.vue'
import Icon from './ui/Icon.vue'
import LoadingState from './ui/LoadingState.vue'

const { t, te } = useI18n()
const tablist = ref<HTMLElement | null>(null)
/** The document as Markdown formatted for reading, or the file's text as it is. */
const plain = ref(false)
/** Agents' facts that disagree with a collected value. */
const conflictCount = computed(() => (kb.facts?.hosts ?? []).reduce((n, h) => n + h.agent.filter((f) => f.conflict).length, 0))

useRoving(tablist, {
  items: '[role=tab]',
  focusgroup: 'tablist',
  current: () => tablist.value?.querySelector<HTMLElement>('[aria-selected=true]') ?? null,
  onMove: (el) => {
    kb.tab = el.dataset.tab as KbTab
  },
})
</script>

<template>
  <div class="kb-description">
    <div ref="tablist" class="kb-tabs" role="tablist" :aria-label="t('kb.tabs.label')" data-testid="kb-tabs">
      <button
        v-for="tab in KB_TABS"
        :id="`kb-tab-${tab}`"
        :key="tab"
        type="button"
        role="tab"
        class="kb-tab"
        :data-tab="tab"
        :data-testid="`kb-tab-${tab}`"
        :aria-selected="kb.tab === tab"
        @click="kb.tab = tab"
      >
        {{ t(`kb.tabs.${tab}`) }}<span
          v-if="tab === 'facts' && conflictCount"
          class="count kb-tab-conflicts"
          data-testid="kb-tab-conflicts"
        ><Icon name="alert" /><span class="visually-hidden">{{ t('kb.facts.countConflicts', { n: conflictCount }) }}</span><span aria-hidden="true">{{ conflictCount }}</span></span>
      </button>
    </div>

    <!-- The document -->
    <div v-show="kb.tab === 'document'" id="kb-panel-document" class="kb-panel" role="tabpanel" aria-labelledby="kb-tab-document" data-testid="kb-document" :data-exists="kb.doc?.exists">
      <LoadingState v-if="kb.detailLoading && !kb.doc" :label="t('common.loading')" />
      <p v-else-if="kb.docProblem" class="message" data-tone="danger" data-testid="kb-document-problem"><Icon name="alert" /><span>{{ kbErrorText(t, te, kb.docProblem) }}</span></p>
      <template v-else-if="kb.doc && kb.doc.exists && kb.doc.text !== null">
        <div class="kb-doc-meta">
          <p class="muted" data-testid="kb-document-time">{{ t('kb.document.generated', { time: when(kb.doc.generated_at), size: formatSize(kb.doc.bytes) }) }}</p>
          <p class="kb-doc-path"><span class="muted">{{ t('kb.document.file') }}</span> <code data-testid="kb-document-path"><template v-for="(part, i) in pathParts(kb.doc.path)" :key="i">{{ part }}<wbr /></template></code></p>
          <div class="segmented" role="group" :aria-label="t('kb.document.showAs')">
            <span class="muted" aria-hidden="true">{{ t('kb.document.showAs') }}</span>
            <span class="segmented-buttons">
              <button type="button" class="btn btn-sm" :aria-pressed="!plain" data-testid="kb-document-formatted" @click="plain = false"><Icon name="check" />{{ t('kb.document.formatted') }}</button>
              <button type="button" class="btn btn-sm" :aria-pressed="plain" data-testid="kb-document-plain" @click="plain = true"><Icon name="check" />{{ t('kb.document.plain') }}</button>
            </span>
          </div>
        </div>
        <p v-if="kb.doc.redacted" class="message" data-tone="info" data-testid="kb-document-redacted"><Icon name="key" /><span>{{ t('kb.document.redacted', { n: kb.doc.redacted }) }}</span></p>
        <pre v-if="plain" class="kb-source" tabindex="0" :aria-label="t('kb.document.plain')" data-testid="kb-document-text">{{ kb.doc.text }}</pre>
        <KbMarkdown v-else :text="kb.doc.text" :level="4" :table-label="t('kb.document.table')" data-testid="kb-document-text" />
      </template>
      <EmptyState v-else-if="kb.doc" icon="book" testid="kb-document-none">
        {{ t('kb.document.none') }}
        <template #hint>{{ t('kb.document.noneHint') }} <code class="kb-doc-path-inline"><template v-for="(part, i) in pathParts(kb.doc.path)" :key="i">{{ part }}<wbr /></template></code></template>
      </EmptyState>
    </div>

    <!-- The facts as data -->
    <div v-show="kb.tab === 'facts'" id="kb-panel-facts" class="kb-panel" role="tabpanel" aria-labelledby="kb-tab-facts" data-testid="kb-facts">
      <KbFacts />
    </div>
  </div>
</template>
