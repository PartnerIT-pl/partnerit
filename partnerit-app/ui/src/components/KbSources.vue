<script setup lang="ts">
// The collectors behind the facts (KbDescription.vue): each by its name, when it last ran, whether that run read everything,
// and what it ran, one press away with a button that copies it. A collector that reads a file instead names the file. A core
// that does not say when its collectors ran yet leaves the time out.
import { useI18n } from 'vue-i18n'
import type { HostFacts } from '../kb-api'
import { sourcesOf } from '../kb-facts'
import { filesRead } from '../kb-fact-text'
import { when } from '../kb-text'
import CopyCommand from './ui/CopyCommand.vue'
import Icon from './ui/Icon.vue'
import { nameOf, useFacts } from './kb-facts-context'

defineProps<{ hosts: HostFacts[] }>()
const { t } = useI18n()
const facts = useFacts()
</script>

<template>
  <p class="field-hint">{{ t('kb.fact.source.hint') }}</p>
  <div v-for="h in hosts" :key="h.host_id" class="fact-block">
    <h6 v-if="facts.system" class="fact-host"><Icon name="server" />{{ nameOf(h) }}</h6>
    <ul class="source-list">
      <li v-for="s in sourcesOf(h)" :key="s.collector" class="source" data-testid="kb-source" :data-collector="s.collector" :data-complete="s.complete">
        <p class="source-head">
          <span class="source-name">{{ facts.text.sourceName(s.collector) }}</span>
          <span v-if="s.at" class="muted">{{ when(s.at) }}</span>
          <span v-if="!s.complete" class="fact-warning"><Icon name="alert" />{{ t('kb.fact.incomplete') }}</span>
        </p>
        <p v-if="filesRead(s.command)" class="source-files muted">{{ t('kb.fact.source.files') }} <template v-for="(f, i) in filesRead(s.command)" :key="f">{{ i ? ', ' : ' ' }}<code class="fact-key">{{ f }}</code></template></p>
        <details v-else-if="s.command" class="kb-more-part">
          <summary>{{ t('kb.fact.source.command') }}</summary>
          <CopyCommand :command="s.command" testid="kb-source-command" />
        </details>
      </li>
    </ul>
  </div>
</template>
