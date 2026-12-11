<script setup lang="ts">
// The duplicate keys of a host record (job-7t6, owner's decision 2026-12-11): the hosts that have the same SSH host key
// or RDP certificate under another machine name. Two forms:
//   - `mark`: the icon after the host's name, an image named "Duplicate keys" whose title (the hover hint) says the
//     whole of it;
//   - the line under the host: the same words in the page, so a keyboard or screen reader user and a person on a touch
//     screen read them too (ui-components/tooltip: what a person needs in order to act is not left in a hint).
// Hosts the reader may not read are counted, never named ("and 1 other host"). The server has no host pages, so the
// names are text; the fingerprints that match are in the host's identity next to it.
import type { DuplicateOf } from '~/utils/api-types'

const props = defineProps<{ of?: DuplicateOf[] | null; mark?: boolean }>()
const { t, locale } = useI18n()

const groups = computed(() => cloneGroups(props.of))
const sentences = computed(() =>
  groups.value.map((g) => {
    const names = g.hosts.map((h) => h.name)
    if (g.hidden) names.push(t('knowledge.clones.more', { n: g.hidden }, g.hidden))
    return t(`knowledge.clones.${g.clause}`, { hosts: listOf(locale.value, names) })
  }),
)
const tip = computed(() => t('knowledge.clones.tip', { details: sentences.value.join(' ') }))
</script>

<template>
  <template v-if="groups.length">
    <span v-if="mark" class="clone-mark" :title="tip" data-clone-mark><AppIcon name="copy" :label="t('knowledge.clones.title')" /></span>
    <p v-else class="clones" data-duplicate-of :data-count="of?.length">
      <span class="clones-title">{{ t('knowledge.clones.title') }}</span>
      <span v-for="(text, index) in sentences" :key="index">{{ text }}</span>
    </p>
  </template>
</template>
