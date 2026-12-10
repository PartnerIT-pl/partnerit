<script setup lang="ts">
// The rule of an incident. A rule is a technical name and is shown as one; it may break after a dot, not inside a
// word. The rule `hook.unchecked.too-large` is not a detection: the application could not check an output because it
// was too large. It is said in words, with the rule as the technical name under them.
const props = defineProps<{ rule: string | null | undefined; secretType?: string | null }>()
const { t } = useI18n()
const parts = computed(() => (props.rule ?? '').split('.'))
</script>

<template>
  <span v-if="isUnchecked({ rule, secret_type: secretType })" class="state-text tone-warning"><AppIcon name="question" /><span>{{ t('incidents.unchecked') }}</span></span>
  <code v-if="rule" class="dotted" :class="{ 'cell-sub': isUnchecked({ rule, secret_type: secretType }) }"><template v-for="(part, index) in parts" :key="index">{{ part }}<template v-if="index < parts.length - 1">.<wbr /></template></template></code>
  <NoValue v-else-if="!isUnchecked({ rule, secret_type: secretType })" />
</template>
