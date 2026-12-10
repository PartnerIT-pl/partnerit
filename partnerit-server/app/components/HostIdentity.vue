<script setup lang="ts">
// How a host is recognised: its addresses and the fingerprints of its SSH host key or RDP certificate, as the stations
// uploaded them. A fingerprint is public (it identifies the machine, it opens nothing), so it is shown whole and can
// be copied.
import type { Fingerprint } from '~/utils/api-types'

defineProps<{ addresses?: string[] | null; fingerprints?: Fingerprint[] | null }>()
const { t } = useI18n()
const label = useLabel()
</script>

<template>
  <span class="cell-stack">
    <span v-if="addresses?.length" class="tags"><code v-for="address in addresses" :key="address" class="tag">{{ address }}</code></span>
    <span v-for="print in fingerprints ?? []" :key="`${print.kind}/${print.value}`" class="fingerprint">
      <span class="muted">{{ label('knowledge.fingerprintKind', print.kind) }}</span>
      <CopyValue :value="print.value" :what="t('knowledge.fingerprintWhat')" short width="14rem" />
    </span>
    <NoValue v-if="!addresses?.length && !fingerprints?.length" />
  </span>
</template>
