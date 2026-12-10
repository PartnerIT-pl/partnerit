<script setup lang="ts">
// Where the secret of an incident got to, in one cell: the places it reached, the places where that is not known, or
// "nowhere" when the application reported "no" for all three. The secret itself is never uploaded.
const props = defineProps<{ reached: { model: string | null; host: string | null; disk: string | null } | null | undefined }>()
const { t } = useI18n()
const places = ['model', 'host', 'disk'] as const
const yes = computed(() => places.filter((place) => props.reached?.[place] === 'yes'))
const unknown = computed(() => places.filter((place) => props.reached?.[place] !== 'yes' && props.reached?.[place] !== 'no'))
</script>

<template>
  <NoValue v-if="!reached" />
  <span v-else class="cell-stack">
    <span v-for="place in yes" :key="place" class="badge badge-danger"><AppIcon name="alert" /><span>{{ t(`incidents.reachedPlace.${place}`) }}</span></span>
    <span v-if="unknown.length" class="state-text tone-warning"><AppIcon name="question" /><span>{{ t('incidents.reachUnknown', { places: unknown.map((place) => t(`incidents.place.${place}`)).join(', ') }) }}</span></span>
    <span v-if="!yes.length && !unknown.length" class="state-text"><AppIcon name="x-circle" /><span>{{ t('incidents.reachedNowhere') }}</span></span>
  </span>
</template>
