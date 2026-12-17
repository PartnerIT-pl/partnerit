<script setup lang="ts">
// A field that chooses one workspace or none (the value ''), each by its whole path, so a name is never read without the
// workspaces above it. The label, the hint and what stands under the field are the form's own.
import { pathText, tree } from '../workspace-scope'
import Icon from './ui/Icon.vue'

defineOptions({ inheritAttrs: false })
const model = defineModel<string>({ required: true })
defineProps<{
  id: string
  /** The words of "none". */
  none: string
  describedby?: string
  invalid?: boolean | 'true'
  /** Workspaces that cannot be chosen: a workspace cannot stand inside itself. */
  without?: Set<string>
  testid: string
  /** Nothing is chosen yet: the words that ask for it, and the value that stands for it. */
  choose?: { value: string; text: string }
}>()
</script>

<template>
  <span class="select-wrap">
    <select :id="id" v-model="model" class="input" :name="id" :aria-describedby="describedby" :aria-invalid="invalid" :data-testid="testid" v-bind="$attrs">
      <option v-if="choose" :value="choose.value" disabled>{{ choose.text }}</option>
      <option value="">{{ none }}</option>
      <option v-for="w in tree.filter((x) => !without?.has(x.id))" :key="w.id" :value="w.id">{{ pathText(w) }}</option>
    </select>
    <Icon name="chevronDown" />
  </span>
</template>
