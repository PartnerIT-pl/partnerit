<script setup lang="ts">
// The value of a fact. It was read from a server or written by an agent, so it is only ever text; the marker of a detected
// secret is set apart, and a field the person emptied says so instead of showing nothing.
import type { FactValue } from '../kb-api'
import { isClearedAccess } from '../kb-text'
import { useFacts } from './kb-facts-context'
import KbMarkedText from './KbMarkedText.vue'

// The fact as a whole, not its value: Vue turns an empty text into "true" for a property that may also be a yes or no.
defineProps<{ fact: { key: string; value: FactValue } }>()
const facts = useFacts()
</script>

<template>
  <span v-if="isClearedAccess(fact.key, fact.value)" class="muted" data-testid="kb-agent-fact-cleared">{{ facts.text.value(fact.key, fact.value) }}</span>
  <KbMarkedText v-else :text="facts.text.value(fact.key, fact.value)" />
</template>
