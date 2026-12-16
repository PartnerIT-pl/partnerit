<script setup lang="ts">
// The link to the core under a terminal or a desktop view (link.ts):
//   - while the link is down and being linked again (`variant` `mark`), a mark over the corner of a terminal or of a
//     desktop view's picture that what is shown is the last picture received; over it, because neither may change
//     size while the link is down (a resize would wait for the link). The core in use has the band under the top bar,
//     which says the same of every view of it (CoreLinkBand.vue), so the mark is for the views of the other cores;
//   - in the foot of a desktop view while the link is up, what the core measured on it every 2 s (`link_quality`):
//     the round trip, and the pictures a second and their rate of all desktop views together (the link's, not this
//     view's alone, which the words say). Numbers follow the interface language (Intl.NumberFormat); nothing is shown
//     until the first measurement, and the value goes with the link. The quality is told in numbers only, never in
//     colour, since the link adapts the pictures to it by itself. When the link has lowered some desktop view's
//     picture to a coarse level (`coarse`: level 3 or 4 of 0..4), a last item says so in words, in the same quiet
//     tone: the person then knows a blurred picture is the link's doing, not the remote desktop's.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { coreLinkDown } from '../cores'
import { link, linkDown } from '../link'
import { app } from '../state'
import Icon from './ui/Icon.vue'

/** `core`: the core of the terminal or view (its id on the list of cores); the measurements are the active core's. */
const props = defineProps<{ variant: 'mark' | 'foot'; core?: string | null }>()
const active = computed(() => props.core === undefined || props.core === (app.state?.active_core ?? null))
const down = computed(() => (active.value ? linkDown() : coreLinkDown(props.core)))
const { t, locale } = useI18n()

const number = (value: number, digits: number) => new Intl.NumberFormat(locale.value, { maximumFractionDigits: digits }).format(value)
const quality = computed(() => {
  const q = link.quality
  if (!q || props.variant !== 'foot' || !active.value) return null
  const kbit = q.kbit_per_second
  const rate = kbit >= 1000 ? t('coreLink.quality.mbit', { n: number(kbit / 1000, 1) }) : t('coreLink.quality.kbit', { n: number(kbit, 0) })
  return {
    rtt: q.rtt_ms === null ? null : t('coreLink.quality.rtt', { n: number(q.rtt_ms, 0) }),
    fps: t('coreLink.quality.fps', { n: number(q.frames_per_second, q.frames_per_second < 10 ? 1 : 0) }),
    rate,
    // An older core sends no `coarse`: no sign.
    coarse: q.coarse === true,
  }
})
</script>

<template>
  <span v-if="variant === 'mark' && down && !active" class="link-down link-down-mark" data-tone="warning" data-testid="link-down-mark">
    <Icon name="refresh" />{{ t('coreLink.lastPicture') }}
  </span>
  <span v-else-if="quality && !down" class="link-quality" data-testid="link-quality">
    <span>{{ t('coreLink.quality.label') }}</span>
    <span v-if="quality.rtt" data-testid="link-quality-rtt">{{ quality.rtt }}</span>
    <span data-testid="link-quality-fps">{{ quality.fps }}</span>
    <span data-testid="link-quality-rate">{{ quality.rate }}</span>
    <span v-if="quality.coarse" data-testid="link-quality-coarse" :data-level="link.quality?.picture_level ?? undefined">{{ t('coreLink.quality.coarse') }}</span>
  </span>
</template>
