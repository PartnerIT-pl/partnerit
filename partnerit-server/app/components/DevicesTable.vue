<script setup lang="ts">
// The devices of the administration as a table, with the one action a device has: revoking it. Revoking is for good
// (the core has to register again and comes back as a new device), so the page asks first, in a dialog that
// opens on "Cancel". After the server's answer the focus stays in the row, whose button is gone.
import type { AdminDevice } from '~/utils/api-types'
import type { ConfirmAsker } from '~/utils/confirm'
import type { ListQuery } from '~/composables/useListQuery'

const props = defineProps<{
  devices: readonly AdminDevice[]
  caption: string
  /** The list this table belongs to: its columns then sort. */
  list?: ListQuery
  /** Show whose device it is (the list of all devices). */
  users?: boolean
}>()
const emit = defineEmits<{ changed: [] }>()

const { t } = useI18n()
const session = useSession()
const { busy, failure, send, clear } = useAction()
const dialog = ref<ConfirmAsker | null>(null)
const table = ref<HTMLElement | null>(null)
/**
 * Where the name of a device's user leads: an administrator opens the user's page; a manager, who cannot, opens the
 * user's cores and application keys under the devices. For anybody else the name is text.
 */
const ownerPage = (userId: string) =>
  session.hasRole('admin') ? `/admin/users/${segment(userId)}` : session.hasRole('manager') ? `/admin/devices/user/${segment(userId)}` : null

/** The list as the server holds it now, after a change whose outcome is not known. */
function checkAgain() {
  clear()
  emit('changed')
}

async function revoke(device: AdminDevice) {
  const confirmed = await dialog.value?.ask({
    title: t('devices.confirmTitle', { name: device.name }),
    text: t('devices.confirmRevoke'),
    confirm: t('devices.revokeConfirm'),
    danger: true,
  })
  if (!confirmed) return
  const answer = await send('POST', `/api/admin/devices/${segment(device.id)}/revoke`, {}, t('devices.revokedDone', { name: device.name }))
  if (!answer) return
  emit('changed')
  await nextTick()
  table.value?.querySelector<HTMLElement>(`[data-device="${CSS.escape(device.id)}"] th`)?.focus()
}
</script>

<template>
  <ActionFailure :failure="failure" @check="checkAgain" />
  <div ref="table" class="table-wrap">
    <table class="data-table" :class="{ wide: users }" :aria-busy="busy">
      <caption>{{ caption }}</caption>
      <thead>
        <tr>
          <SortHeader v-if="list" :list="list" column="name" :label="t('devices.name')" />
          <th v-else scope="col">{{ t('devices.name') }}</th>
          <th scope="col">{{ t('devices.reported') }}<span class="cell-sub">{{ t('devices.reportedBy') }}</span></th>
          <template v-if="users">
            <SortHeader v-if="list" :list="list" column="user" :label="t('devices.user')" />
            <th v-else scope="col">{{ t('devices.user') }}</th>
          </template>
          <SortHeader v-if="list" :list="list" column="first_seen" :label="t('devices.firstSeen')" />
          <th v-else scope="col">{{ t('devices.firstSeen') }}</th>
          <SortHeader v-if="list" :list="list" column="last_seen" :label="t('devices.lastSeen')" />
          <th v-else scope="col">{{ t('devices.lastSeen') }}</th>
          <th scope="col">{{ t('devices.state') }}</th>
          <th scope="col" class="actions">{{ t('common.actions') }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="device in props.devices" :key="device.id" :data-device="device.id">
          <th scope="row" tabindex="-1" :data-label="t('devices.name')">
            {{ device.name }}
            <span class="cell-sub"><CopyValue :value="device.id" :what="t('common.deviceId')" short :width="users ? '11rem' : '14rem'" /></span>
            <!-- The core's delegated sign-ins, given and received: a list of their own, beside its audit log. -->
            <NuxtLink class="cell-sub" :to="{ path: '/audit/delegations', query: { device: device.id } }" :aria-label="t('devices.delegationsOf', { name: device.name })" data-device-delegations>{{ t('devices.delegations') }}</NuxtLink>
          </th>
          <!-- What the core said about itself when it registered: the host it runs on and the account it runs as. The
               server checks the shape of that text, not its truth, so the column header says whose word it is. Host and
               account are one part of the cell, so on a narrow screen they stay together beside the label; the host
               breaks only after a dot, never inside a name. -->
          <td :data-label="t('devices.reportedLabel')">
            <span v-if="device.host || device.account" class="cell-lines">
              <span v-if="device.host" class="dotted" data-reported="host"><template v-for="(part, index) in device.host.split('.')" :key="index">{{ part }}<template v-if="index < device.host.split('.').length - 1">.<wbr /></template></template></span>
              <span v-if="device.account" class="cell-sub cell-text" data-reported="account">{{ t('devices.reportedAccount', { account: device.account }) }}</span>
            </span>
            <NoValue v-else :text="t('devices.reportedNone')" />
          </td>
          <td v-if="users" :data-label="t('devices.user')">
            <!-- The user was deleted: the device keeps the stored identifier, and there is no page to link to. -->
            <template v-if="device.userId && device.userName === null">
              <span data-user="deleted">{{ t('devices.deletedUser') }}</span>
              <span class="cell-sub"><CopyValue :value="device.userId" :what="t('common.userId')" short width="10rem" /></span>
            </template>
            <template v-else>
              <NuxtLink v-if="device.userId && ownerPage(device.userId)" :to="ownerPage(device.userId)!" data-owner-link>{{ device.userName }}</NuxtLink>
              <template v-else>{{ device.userName }}</template>
              <span class="cell-sub">{{ device.userEmail }}</span>
            </template>
          </td>
          <td :data-label="t('devices.firstSeen')"><TimeUtc :value="device.firstSeenAt" minutes /></td>
          <td :data-label="t('devices.lastSeen')"><TimeUtc :value="device.lastSeenAt" minutes /></td>
          <td :data-label="t('devices.state')">
            <StateBadge group="deviceState" :value="deviceStateOf(device)" />
            <!-- How its sign-in came: through another core of the same user (delegation), named and linked to that core
                 in the list of devices, and when this core redeemed that delegation. Nothing is shown for a sign-in with
                 a password and a code. -->
            <span v-if="device.signedInThrough" class="cell-sub" data-signed-in-through>
              <template v-if="device.signedInThrough.name">{{ t('devices.signedInThrough') }} <NuxtLink class="ref-name" :to="{ path: '/admin/devices', query: { q: device.signedInThrough.id } }" :aria-label="t('devices.signedInThroughNamed', { name: device.signedInThrough.name })">{{ device.signedInThrough.name }}</NuxtLink></template>
              <template v-else>{{ t('devices.signedInThroughRemoved') }} <CopyValue :value="device.signedInThrough.id" :what="t('common.deviceId')" short width="8rem" /></template>
              <!-- The space is a text node of its own: the template compiler drops whitespace between two tags. -->
              <template v-if="device.signedInThrough.redeemedAt">{{ ' ' }}<span class="nowrap" data-signed-in-at>{{ t('devices.signedInThroughAt') }} <TimeUtc :value="device.signedInThrough.redeemedAt" minutes /></span></template>
            </span>
            <template v-if="device.revokedAt">
              <span class="cell-sub"><TimeUtc :value="device.revokedAt" minutes /></span>
              <!-- Who revoked it: the system when its user was deleted, an administrator by name, or one whose account is gone since. -->
              <span v-if="device.revokedBy === USER_DELETED_REVOKER" class="cell-sub" data-revoked-by="user-deleted">{{ t('devices.revokedWithUser') }}</span>
              <span v-else-if="device.revokedByName" class="cell-sub" data-revoked-by="named">{{ t('devices.revokedBy', { name: device.revokedByName }) }}</span>
              <span v-else-if="device.revokedBy" class="cell-sub" data-revoked-by="removed">{{ t('devices.revokedByRemoved') }} <CopyValue :value="device.revokedBy" :what="t('common.userId')" short width="8rem" /></span>
            </template>
          </td>
          <td class="actions" :data-label="t('common.actions')">
            <button v-if="!device.revokedAt" type="button" class="button" data-action="revoke-device" :aria-label="t('devices.revokeNamed', { name: device.name })" @click="revoke(device)">{{ t('devices.revoke') }}</button>
            <NoValue v-else :text="t('devices.noAction')" />
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <ConfirmDialog ref="dialog" />
</template>
