<script setup lang="ts">
// One version of a document (GET /api/manager/knowledge/documents/<document>/versions/<n>): when it was generated,
// its hash and size, whether it differs from the version before it, and the notes that existed by then. The text of a
// document is not uploaded, so there is none to show.
import type { VersionDetail } from '~/utils/api-types'

const { t, n } = useI18n()
const route = useRoute()
const id = computed(() => param(route.params.document))
const number = computed(() => param(route.params.n))
const { data, state, detail, reload } = useApi<VersionDetail>(() => ({ path: `/api/manager/knowledge/documents/${segment(id.value)}/versions/${segment(number.value)}` }))
const version = computed(() => data.value?.version ?? null)
const crumbs = computed(() => [
  { to: '/knowledge', label: t('knowledge.title') },
  ...(version.value?.system_id ? [{ to: systemPage(version.value.system_id), label: t('knowledge.system') }] : []),
  { to: documentPage(id.value), label: t('knowledge.document') },
])
const previous = computed(() => (data.value?.previous ? data.value.previous.version : null))
const next = computed(() => (version.value && data.value && version.value.version < data.value.versions ? version.value.version + 1 : null))
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="t('knowledge.versionTitle', { version: number })" :crumbs="crumbs">
      <template v-if="version" #actions>
        <NuxtLink v-if="previous" class="button" rel="prev" :to="versionPage(id, previous)"><AppIcon name="chevron-left" />{{ t('knowledge.previousVersion') }}</NuxtLink>
        <NuxtLink v-if="next" class="button" rel="next" :to="versionPage(id, next)">{{ t('knowledge.nextVersion') }}<AppIcon name="chevron-right" /></NuxtLink>
      </template>
    </PageHead>

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :back="{ to: documentPage(id), label: t('knowledge.backToDocument') }" @retry="reload" />
    <template v-else-if="version && data">
      <div class="notice notice-info">
        <AppIcon name="info" />
        <p>{{ t('knowledge.noText') }}</p>
      </div>

      <div class="columns">
        <section class="panel facts" aria-labelledby="version-about">
          <h2 id="version-about">{{ t('knowledge.version') }}</h2>
          <dl>
            <dt>{{ t('knowledge.document') }}</dt>
            <dd><NuxtLink :to="documentPage(id)"><DocumentName :id="data.document_id" /></NuxtLink></dd>
            <dt>{{ t('knowledge.version') }}</dt>
            <dd>{{ t('knowledge.versionOf', { version: version.version, versions: data.versions }) }}</dd>
            <dt>{{ t('knowledge.generated') }}</dt>
            <dd><TimeUtc :value="version.at" zone /></dd>
            <dt>{{ t('common.hash') }} (SHA-256)</dt>
            <dd><CopyValue v-if="version.sha256" :value="version.sha256" :what="t('knowledge.hashWhat')" /><NoValue v-else /></dd>
            <dt>{{ t('common.size') }}</dt>
            <dd><template v-if="version.bytes !== null">{{ byteSize(version.bytes, n) }} <span class="muted">({{ t('common.bytes', { count: n(version.bytes) }) }})</span></template><NoValue v-else /></dd>
            <dt>{{ t('common.device') }}</dt>
            <dd><NamedRef :value="version.device" :what="t('common.deviceId')" /></dd>
            <dt>{{ t('common.uploadedBy') }}</dt>
            <dd><NamedRef :value="version.uploaded_by" :what="t('common.userId')" /></dd>
          </dl>
        </section>

        <section class="panel facts" aria-labelledby="version-change">
          <h2 id="version-change">{{ t('knowledge.changed') }}</h2>
          <p v-if="!data.previous" class="muted">{{ t('knowledge.first') }}</p>
          <template v-else>
            <p>
              <span v-if="data.changed" class="state-text tone-warning"><AppIcon name="circle-dot" /><span>{{ t('knowledge.changedYes') }}</span></span>
              <span v-else class="state-text"><AppIcon name="check" /><span>{{ t('knowledge.changedNo') }}</span></span>
            </p>
            <dl>
              <dt>{{ t('knowledge.previous') }}</dt>
              <dd><NuxtLink :to="versionPage(id, data.previous.version)">{{ t('knowledge.versionNumber', { version: data.previous.version }) }}</NuxtLink></dd>
              <dt>{{ t('common.hash') }} (SHA-256)</dt>
              <dd><CopyValue v-if="data.previous.sha256" :value="data.previous.sha256" :what="t('knowledge.hashWhat')" /><NoValue v-else /></dd>
              <dt>{{ t('common.size') }}</dt>
              <dd><template v-if="data.previous.bytes !== null">{{ byteSize(data.previous.bytes, n) }}</template><NoValue v-else /></dd>
            </dl>
          </template>
        </section>
      </div>

      <section class="section" aria-labelledby="version-notes">
        <div class="section-head">
          <h2 id="version-notes">{{ t('knowledge.notesTitle') }}</h2>
          <span class="count">{{ t('knowledge.notesUpTo') }}</span>
        </div>
        <NotesList :notes="data.notes" :empty="t('knowledge.notesEmpty')" />
      </section>
    </template>
  </div>
</template>
