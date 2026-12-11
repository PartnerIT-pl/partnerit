<script setup lang="ts">
// The cores and the application keys of one user, for a manager (administrator and manager). The user's page
// (/admin/users/<id>) is the administrator's, because the account itself is; a manager reaches this page from the
// name of the user in the list of devices. Both parts come from endpoints a manager may read: the list of devices
// filtered by owner (which also gives the user's name) and GET /api/admin/users/<id>/window-keys. An identifier that
// names neither a core nor a key is shown as "not found".
import type { AdminDevice, Page, WindowKey } from '~/utils/api-types'
import type { ApiState } from '~/composables/useApi'

const { t, n } = useI18n()
const route = useRoute()
const session = useSession()
const id = computed(() => param(route.params.id))
const devices = useApi<Page<AdminDevice>>(() => ({ path: '/api/admin/devices', query: { user: id.value, limit: 200 } }))
const windowKeys = useApi<{ items: WindowKey[] }>(() => ({ path: `/api/admin/users/${segment(id.value)}/window-keys` }))
const own = computed(() => devices.data.value?.items ?? [])
const keys = computed(() => windowKeys.data.value?.items ?? [])
/** The user as the list of devices names them; a deleted user keeps the identifier only. */
const owner = computed(() => own.value[0] ?? null)
const name = computed(() => owner.value?.userName ?? null)
const view = computed<ApiState>(() => {
  const states = [devices.state.value, windowKeys.state.value]
  const failed = states.find((state) => state !== 'ready' && state !== 'loading')
  if (failed) return failed
  if (states.includes('loading')) return 'loading'
  return own.value.length || keys.value.length ? 'ready' : 'missing'
})
const title = computed(() => name.value ?? (owner.value ? t('devices.deletedUser') : t('ownerPage.unknown')))
const crumbs = computed(() => [{ to: '/admin/devices', label: t('devices.title') }])
const back = computed(() => ({ to: '/admin/devices', label: t('ownerPage.backToDevices') }))

function reload() {
  devices.reload()
  windowKeys.reload()
}
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="title" :crumbs="crumbs" :lead="t('ownerPage.lead')" />

    <ViewState v-if="view !== 'ready'" :state="view" :back="back" @retry="reload" />
    <template v-else>
      <section class="panel facts" aria-labelledby="owner-account">
        <h2 id="owner-account">{{ t('ownerPage.account') }}</h2>
        <dl>
          <dt>{{ t('users.name') }}</dt>
          <dd><template v-if="name">{{ name }}</template><span v-else class="muted">{{ t('devices.deletedUser') }}</span></dd>
          <template v-if="owner?.userEmail">
            <dt>{{ t('login.email') }}</dt>
            <dd>{{ owner.userEmail }}</dd>
          </template>
          <dt>{{ t('common.identifier') }}</dt>
          <dd><CopyValue :value="id" :what="t('common.userId')" /></dd>
        </dl>
        <p v-if="session.hasRole('admin')"><NuxtLink :to="`/admin/users/${segment(id)}`" data-user-page>{{ t('ownerPage.userPage') }}</NuxtLink></p>
        <p v-else class="muted">{{ t('ownerPage.accountByAdmin') }}</p>
      </section>

      <section class="section stack" aria-labelledby="owner-window-keys">
        <h2 id="owner-window-keys">{{ t('windowKeys.title') }}</h2>
        <p class="muted">{{ t('windowKeys.lead') }}</p>
        <WindowKeysTable v-if="keys.length" :keys="keys" :caption="t('windowKeys.caption', { count: n(keys.length) })" @changed="windowKeys.reload" />
        <p v-else class="muted" data-window-keys="none">{{ t('windowKeys.empty') }}</p>
      </section>

      <section class="section" aria-labelledby="owner-devices">
        <h2 id="owner-devices">{{ t('users.devicesOf') }}</h2>
        <DevicesTable v-if="own.length" :devices="own" :caption="t('devices.caption', { count: n(own.length) })" @changed="devices.reload" />
        <p v-else class="muted">{{ t('users.noDevices') }}</p>
      </section>
    </template>
  </div>
</template>
