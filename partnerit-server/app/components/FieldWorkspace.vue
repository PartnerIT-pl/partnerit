<script setup lang="ts">
// The filter by workspace: the paths of the tree, in its order. It is there once the organisation has a workspace, or when
// the address already filters by one, so a person whose organisation has none does not meet the word.
const model = defineModel<string>({ default: '' })
defineProps<{ hint?: string }>()
const { t } = useI18n()
const { any, options } = useWorkspaces()
</script>

<template>
  <FieldSelect v-if="any || model" v-model="model" name="workspace" :label="t('workspaces.one')" :hint="hint ?? t('workspaces.hint')" :options="options" :span="2" />
</template>
