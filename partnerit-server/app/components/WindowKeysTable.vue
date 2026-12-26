<script setup lang="ts">
// The keys of the PartnerIT application that a user signed in with (GET /api/admin/users/<id>/window-keys; on the user's
// page and on the manager's page of the user's cores), with the
// one action a key has: revoking it. A revoked key stays revoked, and the cores it would sign the user in on are
// refused from then on, so the page asks first, in a dialog that opens on "Cancel". After the server's answer the
// focus stays in the row, whose button is gone.
import type { WindowKey } from '~/utils/api-types'
import type { ConfirmAsker } from '~/utils/confirm'

const props = defineProps<{ keys: readonly WindowKey[]; caption: string }>()
const emit = defineEmits<{ changed: [] }>()

const { t } = useI18n()
const session = useSession()
const { busy, failure, send, clear } = useAction()
const dialog = ref<ConfirmAsker | null>(null)
const table = ref<HTMLElement | null>(null)

/** The list as the server holds it now, after a change whose outcome is not known. */
function checkAgain() {
  clear()
  emit('changed')
}

async function revoke(key: WindowKey) {
  const confirmed = await dialog.value?.ask({
    title: t('windowKeys.confirmTitle', { fingerprint: key.fingerprint }),
    text: t('windowKeys.confirmRevoke'),
    confirm: t('windowKeys.revokeConfirm'),
    danger: true,
  })
  if (!confirmed) return
  const answer = await send('POST', `/api/admin/window-keys/${segment(key.id)}/revoke`, {}, t('windowKeys.revokedDone', { fingerprint: key.fingerprint }))
  if (!answer) return
  emit('changed')
  await nextTick()
  table.value?.querySelector<HTMLElement>(`[data-window-key="${CSS.escape(key.id)}"] th`)?.focus()
}
</script>

<template>
  <ActionFailure :failure="failure" @check="checkAgain" />
  <div ref="table" class="table-wrap">
    <table class="data-table" :aria-busy="busy">
      <caption>{{ caption }}</caption>
      <thead>
        <tr>
          <th scope="col">{{ t('windowKeys.key') }}<span class="cell-sub">{{ t('windowKeys.keyBy') }}</span></th>
          <th scope="col">{{ t('windowKeys.firstLogin') }}</th>
          <th scope="col">{{ t('windowKeys.lastUsed') }}</th>
          <th scope="col">{{ t('windowKeys.state') }}</th>
          <th scope="col" class="actions">{{ t('common.actions') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="key in props.keys" :key="key.id" :data-window-key="key.id">
          <th scope="row" tabindex="-1" :data-label="t('windowKeys.keyLabel')"><code data-fingerprint>{{ key.fingerprint }}</code></th>
          <td :data-label="t('windowKeys.firstLogin')">
            <TimeUtc :value="key.firstLoginAt" minutes />
            <!-- The core the first sign-in with a password and a code went through. -->
            <span class="cell-sub" data-first-login-device>
              <template v-if="key.firstLoginDeviceName">{{ t('windowKeys.through') }} <NuxtLink class="ref-name" :to="{ path: '/admin/devices', query: { q: key.firstLoginDevice } }" :aria-label="t('windowKeys.throughNamed', { name: key.firstLoginDeviceName })">{{ key.firstLoginDeviceName }}</NuxtLink></template>
              <template v-else>{{ t('windowKeys.throughRemoved') }} <CopyValue :value="key.firstLoginDevice" :what="t('common.deviceId')" short width="8rem" /></template>
            </span>
          </td>
          <td :data-label="t('windowKeys.lastUsed')">
            <TimeUtc v-if="key.lastUsedAt" :value="key.lastUsedAt" minutes />
            <NoValue v-else :text="t('windowKeys.neverUsed')" />
          </td>
          <td :data-label="t('windowKeys.state')">
            <StateBadge group="windowKeyState" :value="key.revokedAt ? 'revoked' : 'active'" />
            <template v-if="key.revokedAt">
              <span class="cell-sub"><TimeUtc :value="key.revokedAt" minutes /></span>
              <span v-if="key.revokedBy && key.revokedBy === session.me.value?.id" class="cell-sub" data-revoked-by="self">{{ t('windowKeys.revokedByYou') }}</span>
              <!-- Another account by its name; one that is gone since by its stored identifier. -->
              <span v-else-if="key.revokedBy && key.revokedByName" class="cell-sub" data-revoked-by="named">{{ t('windowKeys.revokedBy', { name: key.revokedByName }) }}</span>
              <span v-else-if="key.revokedBy" class="cell-sub" data-revoked-by="removed">{{ t('windowKeys.revokedByRemoved') }} <CopyValue :value="key.revokedBy" :what="t('common.userId')" short width="8rem" /></span>
            </template>
          </td>
          <td class="actions" :data-label="t('common.actions')">
            <button v-if="!key.revokedAt" type="button" class="button" data-action="revoke-window-key" :aria-label="t('windowKeys.revokeNamed', { fingerprint: key.fingerprint })" @click="revoke(key)">{{ t('windowKeys.revoke') }}</button>
            <NoValue v-else :text="t('windowKeys.noAction')" />
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <ConfirmDialog ref="dialog" />
</template>
