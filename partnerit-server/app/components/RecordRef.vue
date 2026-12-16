<script setup lang="ts">
// A cluster or a cloud account as a row names it: its icon, its label as a link to its page and, with `words`, what it is
// ("Kubernetes cluster, AWS"). The icon has the kind as its text where the words are left out.
const props = defineProps<{ id: string; kind: string; name?: string | null; provider?: string | null; words?: boolean }>()
const label = useLabel()
const what = computed(() => [label('knowledge.kind', props.kind), label('knowledge.provider', props.provider)].filter(Boolean).join(', '))
</script>

<template>
  <span class="record-ref" data-ref="record" :data-kind="kind">
    <AppIcon :name="recordIcon(kind)" :label="words ? undefined : label('knowledge.kind', kind)" />
    <span :class="{ 'cell-lines': words }">
      <NuxtLink :to="recordPage(id)">{{ name || id }}</NuxtLink>
      <span v-if="words" class="cell-sub">{{ what }}</span>
      <slot />
    </span>
  </span>
</template>
