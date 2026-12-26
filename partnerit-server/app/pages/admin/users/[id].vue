<script setup lang="ts">
// One account (administrator): GET /api/admin/users/<id>; the user's devices come from the list of devices (filtered by owner),
// the keys of the PartnerIT application the user signed in with from GET /api/admin/users/<id>/window-keys. Every action here is the server's:
// the page asks before the ones that end sessions or cannot be taken back, and shows the server's refusal as it is.
import type { AdminDevice, AdminUser, Invitation, Page, WindowKey } from '~/utils/api-types'
import type { ConfirmAsker } from '~/utils/confirm'
import type { ApiState } from '~/composables/useApi'

const { t, n } = useI18n()
const label = useLabel()
const route = useRoute()
const router = useRouter()
const session = useSession()
const id = computed(() => param(route.params.id))
const { data: user, state, reload } = useApi<AdminUser>(() => ({ path: `/api/admin/users/${segment(id.value)}` }))
const devices = useApi<Page<AdminDevice>>(() => ({ path: '/api/admin/devices', query: { user: id.value, limit: 200 } }))
/** An unknown id is the server's 404: the same "not found" a missing record gets. */
const view = computed<ApiState>(() => state.value)
const own = computed(() => devices.data.value?.items ?? [])
const windowKeys = useApi<{ items: WindowKey[] }>(() => ({ path: `/api/admin/users/${segment(id.value)}/window-keys` }))
const keys = computed(() => windowKeys.data.value?.items ?? [])
const self = computed(() => session.me.value?.id === id.value)
const crumbs = computed(() => [{ to: '/admin/users', label: t('users.title') }])
const back = computed(() => ({ to: '/admin/users', label: t('users.backToList') }))

const dialog = ref<ConfirmAsker | null>(null)
const action = useAction()
const done = ref('')
const invitation = ref<Invitation | null>(null)
/** The e-mail address is kept for the texts that follow an action, also after the account is gone from the list. */
const email = computed(() => user.value?.email ?? '')
const address = (suffix = '') => `/api/admin/users/${segment(id.value)}${suffix}`

/** What an unknown outcome means for the change that was sent, where the page itself cannot show it. */
const hint = ref('')

/** The account as the server holds it now, after a change whose outcome is not known; the roles in the form too. */
async function checkAgain() {
  action.clear()
  await reload()
  roles.value = [...(user.value?.roles ?? [])]
}

function finished(text: string) {
  done.value = text
}

// ---- roles ----
const roles = ref<string[]>([])
const rolesError = ref('')
watch(
  () => user.value?.roles.join(','),
  () => (roles.value = [...(user.value?.roles ?? [])]),
  { immediate: true },
)

async function saveRoles() {
  done.value = ''
  rolesError.value = roles.value.length ? '' : t('users.rolesNeeded')
  if (rolesError.value) return
  const text = t('users.rolesSaved', { email: email.value })
  hint.value = ''
  if (!(await action.send('PUT', address('/roles'), { roles: [...roles.value] }, text))) return
  finished(text)
  // The administrator's own roles decide the navigation: read the session again.
  if (self.value) await session.retry()
  await reload()
}

// ---- sign-in and sessions ----
async function invite() {
  done.value = ''
  const confirmed = await dialog.value?.ask({
    title: t('users.confirmInviteTitle', { email: email.value }),
    text: self.value ? `${t('users.confirmInvite')} ${t('users.confirmSelf')}` : t('users.confirmInvite'),
    confirm: t('users.inviteConfirm'),
    danger: true,
  })
  if (!confirmed) return
  hint.value = t('users.inviteUnanswered')
  const answer = await action.send<{ invitation: Invitation }>('POST', address('/invitation'), {}, t('users.invitedDone', { email: email.value }))
  if (!answer) return
  invitation.value = answer.invitation
  // A new invitation for the administrator's own account ended this session: the next read would leave for the
  // sign-in page and take the link away, so the page reads nothing more.
  if (!self.value) await reload()
}

async function revokeSessions() {
  done.value = ''
  const confirmed = await dialog.value?.ask({
    title: t('users.confirmRevokeTitle', { email: email.value }),
    text: self.value ? `${t('users.confirmRevoke')} ${t('users.confirmSelf')}` : t('users.confirmRevoke'),
    confirm: t('users.revokeSessions'),
  })
  if (!confirmed) return
  const text = t('users.sessionsRevoked', { email: email.value })
  hint.value = t('users.revokeUnanswered')
  if (await action.send('POST', address('/revoke-sessions'), {}, text)) finished(text)
}

/** What the administrator types as the reason of a ban: kept with the ban and shown on this page (at most 200 characters). */
const banReason = ref('')

async function ban() {
  done.value = ''
  const confirmed = await dialog.value?.ask({ title: t('users.confirmBanTitle', { email: email.value }), text: t('users.confirmBan'), confirm: t('users.ban'), danger: true })
  if (!confirmed) return
  const text = t('users.banDone', { email: email.value })
  const reason = banReason.value.trim()
  hint.value = ''
  if (!(await action.send('POST', address('/ban'), reason ? { reason } : {}, text))) return
  banReason.value = ''
  finished(text)
  await reload()
}

async function unban() {
  done.value = ''
  const text = t('users.unbanDone', { email: email.value })
  hint.value = ''
  if (!(await action.send('POST', address('/unban'), {}, text))) return
  finished(text)
  await reload()
}

async function remove() {
  done.value = ''
  const gone = email.value
  const confirmed = await dialog.value?.ask({ title: t('users.confirmDeleteTitle', { email: gone }), text: t('users.confirmDelete'), confirm: t('users.delete'), danger: true })
  if (!confirmed) return
  hint.value = ''
  if (await action.send('DELETE', address(), undefined, t('users.deleted', { email: gone }))) await router.push('/admin/users')
}
</script>

<template>
  <div class="page page-narrow">
    <PageHead :title="user ? user.name : t('users.oneUnknown')" :crumbs="crumbs">
      <template v-if="user" #state>
        <StateBadge group="userState" :value="userStateOf(user)" />
        <span v-if="self" class="tag">{{ t('users.you') }}</span>
      </template>
    </PageHead>

    <!-- Outside the view's own state: a failed re-read of the list must not take the link away. -->
    <InvitationNotice v-if="invitation" :key="invitation.url" :email="email" :invitation="invitation" @close="invitation = null" />

    <ViewState v-if="view !== 'ready'" :state="view" :back="back" @retry="reload" />
    <template v-else-if="user">
      <ActionFailure :failure="action.failure.value" :hint="hint" @check="checkAgain" />
      <p v-if="done" class="notice notice-success" data-done><AppIcon name="check-circle" /><span>{{ done }}</span></p>

      <section class="panel facts" aria-labelledby="user-account">
        <h2 id="user-account">{{ t('users.account') }}</h2>
        <dl>
          <dt>{{ t('users.name') }}</dt>
          <dd>{{ user.name }}</dd>
          <dt>{{ t('login.email') }}</dt>
          <dd>{{ user.email }}</dd>
          <dt>{{ t('users.status') }}</dt>
          <dd><StateBadge group="userState" :value="userStateOf(user)" plain /> <span class="muted">{{ t(`users.stateText.${userStateOf(user)}`) }}</span></dd>
          <template v-if="user.banned">
            <dt>{{ t('users.banReason') }}</dt>
            <dd data-ban-reason><template v-if="user.banReason">{{ user.banReason }}</template><span v-else class="muted">{{ t('users.noBanReason') }}</span></dd>
            <dt>{{ t('users.banEnds') }}</dt>
            <dd data-ban-expires><TimeUtc v-if="user.banExpires" :value="user.banExpires" zone /><template v-else>{{ t('users.banNoEnd') }}</template></dd>
          </template>
          <dt>{{ t('users.created') }}</dt>
          <dd><TimeUtc :value="user.createdAt" zone /></dd>
          <dt>{{ t('common.identifier') }}</dt>
          <dd><CopyValue :value="user.id" :what="t('common.userId')" /></dd>
        </dl>
      </section>

      <section class="panel stack" aria-labelledby="user-roles">
        <h2 id="user-roles">{{ t('users.roles') }}</h2>
        <form class="form" method="post" novalidate data-form="roles" @submit.prevent="saveRoles">
          <RoleChecks v-model="roles" :legend="t('users.rolesLegend', { name: user.name })" :lock-admin="self" :error="rolesError" />
          <p class="field-hint">{{ t('users.rolesHint') }}</p>
          <div class="button-row">
            <button class="button button-primary" type="submit" :aria-disabled="action.busy.value">{{ t('users.saveRoles') }}</button>
          </div>
        </form>
      </section>

      <section class="panel stack" aria-labelledby="user-access">
        <h2 id="user-access">{{ t('users.access') }}</h2>
        <ul class="action-list">
          <li>
            <p>{{ t('users.inviteText') }}</p>
            <button type="button" class="button" data-action="invite" @click="invite">{{ t('users.invite') }}</button>
          </li>
          <li>
            <p>{{ t('users.revokeText') }}</p>
            <button type="button" class="button" data-action="revoke-sessions" @click="revokeSessions">{{ t('users.revokeSessions') }}</button>
          </li>
          <li v-if="!self && !user.banned">
            <p>{{ t('users.banText') }}</p>
            <form class="action-form" method="post" novalidate data-form="ban" @submit.prevent="ban">
              <div class="field">
                <label for="ban-reason">{{ t('users.banReasonField') }}</label>
                <input id="ban-reason" v-model="banReason" class="input" name="reason" type="text" maxlength="200" autocomplete="off" />
              </div>
              <button type="submit" class="button" data-action="ban">{{ t('users.ban') }}</button>
            </form>
          </li>
          <li v-if="!self && user.banned">
            <p>{{ t('users.unbanText') }}</p>
            <button type="button" class="button" data-action="unban" @click="unban">{{ t('users.unban') }}</button>
          </li>
          <li v-if="!self">
            <p>{{ t('users.deleteText') }}</p>
            <button type="button" class="button button-danger" data-action="delete" @click="remove">{{ t('users.delete') }}</button>
          </li>
        </ul>
        <p v-if="self" class="muted">{{ t('users.self') }}</p>
      </section>

      <section class="section stack" aria-labelledby="user-window-keys">
        <h2 id="user-window-keys">{{ t('windowKeys.title') }}</h2>
        <p class="muted">{{ t('windowKeys.lead') }}</p>
        <ViewState v-if="windowKeys.state.value !== 'ready'" :state="windowKeys.state.value" @retry="windowKeys.reload" />
        <WindowKeysTable v-else-if="keys.length" :keys="keys" :caption="t('windowKeys.caption', { count: n(keys.length) })" @changed="windowKeys.reload" />
        <p v-else class="muted" data-window-keys="none">{{ t('windowKeys.empty') }}</p>
      </section>

      <section class="section" aria-labelledby="user-devices">
        <h2 id="user-devices">{{ t('users.devicesOf') }}</h2>
        <ViewState v-if="devices.state.value !== 'ready'" :state="devices.state.value" @retry="devices.reload" />
        <DevicesTable v-else-if="own.length" :devices="own" :caption="t('devices.caption', { count: n(own.length) })" @changed="devices.reload" />
        <p v-else class="muted">{{ t('users.noDevices') }}</p>
      </section>
    </template>
    <ConfirmDialog ref="dialog" />
  </div>
</template>
