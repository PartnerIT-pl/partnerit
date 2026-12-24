<script setup lang="ts">
// The rule of an incident. A rule is a technical name and is shown as one; it may break after a dot, not inside a
// word or at its hyphens (`whole`). The rules `hook.unchecked.…` are not detections: the application could not
// check an output because it was too large or could not be read. It is said in words, with the rule as the technical name under them.
const props = defineProps<{ rule: string | null | undefined; secretType?: string | null }>()
const { t } = useI18n()
const parts = computed(() => (props.rule ?? '').split('.'))
</script>

<template>
  <span v-if="isUnchecked({ rule, secret_type: secretType })" class="state-text tone-warning"><AppIcon name="question" /><span>{{ t(uncheckedTexts(rule).title) }}</span></span>
  <code v-if="rule" class="dotted" :class="{ 'cell-sub': isUnchecked({ rule, secret_type: secretType }) }"><template v-for="(part, index) in parts" :key="index"><span class="whole">{{ part }}{{ index < parts.length - 1 ? '.' : '' }}</span><wbr v-if="index < parts.length - 1" /></template></code>
  <NoValue v-else-if="!isUnchecked({ rule, secret_type: secretType })" />
</template>
