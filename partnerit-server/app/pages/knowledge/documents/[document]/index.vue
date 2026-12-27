<script setup lang="ts">
// One document of the knowledge base: its versions and its notes (GET /api/manager/knowledge/documents/<document>).
// A version is a regeneration of the document on a station; the station uploads its hash and its size, not its text.
import type { DocumentDetail } from '~/utils/api-types'

const { t, n } = useI18n()
const route = useRoute()
const id = computed(() => param(route.params.document))
const { data, state, detail, reload } = useApi<DocumentDetail>(() => ({ path: `/api/manager/knowledge/documents/${segment(id.value)}` }))
const documentName = useDocumentName()
const subject = computed(() => documentSubject(id.value))
const systemId = computed(() => (subject.value.kind === 'system' ? subject.value.id : (data.value?.system_id ?? null)))
const crumbs = computed(() => [
  { to: '/knowledge', label: t('knowledge.title') },
  ...(systemId.value && !data.value?.system_name_hidden ? [{ to: systemPage(systemId.value), label: t('knowledge.system') }] : []),
])
/** Newest first: the version a reader wants is the current one. */
const versions = computed(() => [...(data.value?.versions ?? [])].reverse())
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="documentName(id, data?.system_name, { namesake: data?.system_namesake, workspace: data?.system_workspace })" :crumbs="crumbs" />

    <ViewState v-if="state !== 'ready'" :state="state" :detail="detail" :back="{ to: '/knowledge', label: t('knowledge.backToList') }" @retry="reload" />
    <template v-else-if="data">
      <section class="panel facts" aria-labelledby="document-about">
        <h2 id="document-about">{{ t('knowledge.document') }}</h2>
        <dl>
          <dt>{{ t('common.identifier') }}</dt>
          <dd><CopyValue :value="data.document_id" :what="t('knowledge.documentId')" /></dd>
          <template v-if="systemId">
            <dt>{{ t('common.system') }}</dt>
            <dd><SystemRef :id="systemId" :name="data.system_name" :hidden="data.system_name_hidden" :namesake="data.system_namesake" :workspace="data.system_workspace" /></dd>
          </template>
        </dl>
        <p class="muted">{{ t('knowledge.noText') }}</p>
      </section>

      <section class="section" aria-labelledby="document-versions">
        <div class="section-head">
          <h2 id="document-versions">{{ t('knowledge.versions') }}</h2>
          <span class="count">{{ n(data.versions.length) }}</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">{{ t('knowledge.version') }}</th>
                <th scope="col">{{ t('knowledge.generated') }}</th>
                <th scope="col">{{ t('common.hash') }}</th>
                <th scope="col" class="num">{{ t('common.size') }}</th>
                <th scope="col">{{ t('common.device') }}</th>
                <th scope="col">{{ t('common.uploadedBy') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="version in versions" :key="version.version">
                <th scope="row" :data-label="t('knowledge.version')"><NuxtLink :to="versionPage(data.document_id, version.version)">{{ t('knowledge.versionNumber', { version: version.version }) }}</NuxtLink></th>
                <td :data-label="t('knowledge.generated')"><TimeUtc :value="version.at" minutes /></td>
                <td :data-label="t('common.hash')"><CopyValue v-if="version.sha256" :value="version.sha256" :what="t('knowledge.hashWhat')" short width="14rem" /><NoValue v-else /></td>
                <td class="num" :data-label="t('common.size')"><template v-if="version.bytes !== null">{{ byteSize(version.bytes, n) }}</template><NoValue v-else /></td>
                <td :data-label="t('common.device')"><NamedRef :value="version.device" :what="t('common.deviceId')" /></td>
                <td :data-label="t('common.uploadedBy')"><NamedRef :value="version.uploaded_by" :what="t('common.userId')" /></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="muted">{{ t('common.timesUtc') }}</p>
      </section>

      <section class="section" aria-labelledby="document-notes">
        <div class="section-head">
          <h2 id="document-notes">{{ t('knowledge.notesTitle') }}</h2>
          <span class="count">{{ n(data.notes.length) }}</span>
        </div>
        <NotesList :notes="data.notes" :empty="t('knowledge.notesEmpty')" />
      </section>
    </template>
  </div>
</template>
