<script setup lang="ts">
// What a confirmation of a way in takes as the person's own: each value with its field and where it comes from. One list
// for the Connect dialog and for the list of the ways in, so no value is confirmed that is not named beside the button.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { AccessEntry } from '../access'
import { originText, unconfirmed } from '../access-confirm'
import { day, valueText } from '../access-text'
import { authorText } from '../kb-text'
import PlainText from './ui/PlainText.vue'

const props = defineProps<{ entry: AccessEntry }>()
const { t, te } = useI18n()
const values = computed(() => unconfirmed(props.entry).map((s) => ({ field: s.field, value: valueText(s.value), origin: originText(t, s, day, (a) => authorText(t, te, a)) })))
</script>

<template>
  <ul class="confirm-values">
    <li v-for="c in values" :key="c.field" data-testid="connect-confirm-item" :data-field="c.field">
      {{ t(`connect.field.${c.field}`) }}: <code><PlainText :text="c.value" /></code><br />
      <span class="muted"><PlainText :text="c.origin" /></span>
    </li>
  </ul>
</template>
