<script setup lang="ts">
// The accounts of the server (GET /api/admin/users; administrator). The server filters, sorts and pages the list; the
// state of the list lives in the address, like on every other list. A new account gets no password from the administrator:
// the server answers with a one-time invitation link, which this page shows once and never keeps.
import type { AdminUser, Invitation, Page } from '~/utils/api-types'

const { t, n } = useI18n()
const label = useLabel()
const session = useSession()
const { announce } = useAnnounce()
const list = useListQuery({ filters: ['q', 'role', 'state'], sorts: ['name', 'email', 'created'], defaultSort: 'name', defaultOrder: 'asc', descendingFirst: ['created'] })
const { data, state, busy, reload } = useApi<Page<AdminUser>>(() => ({ path: '/api/admin/users', query: list.apiQuery.value }))
const shown = computed(() => data.value?.items ?? [])
const total = computed(() => data.value?.total ?? 0)
watch(data, (page) => {
  if (page) announce(page.total ? t('users.found', { count: n(page.total) }) : t('filters.noMatch'))
})

const roles = computed(() => ROLES.map((value) => ({ value, label: label('role', value) })))
const states = computed(() => (['active', 'pending', 'banned'] as const).map((value) => ({ value, label: label('userState', value) })))

// ---- a new user ----
const create = useAction()
const adding = ref(false)
const opener = ref<HTMLElement | null>(null)
const emailField = ref<HTMLInputElement | null>(null)
const form = reactive({ email: '', name: '', roles: ['operator'] as string[] })
const errors = reactive({ email: '', roles: '' })
const invitation = ref<{ email: string; invitation: Invitation } | null>(null)

async function open() {
  adding.value = true
  await nextTick()
  emailField.value?.focus()
}

function close() {
  adding.value = false
  create.clear()
  errors.email = errors.roles = ''
  opener.value?.focus()
}

/** Whether the account was made: the list with this address as its filter, under the form that keeps what was typed. */
async function checkAgain() {
  create.clear()
  await list.apply({ q: form.email })
  await reload()
}

async function submit() {
  const email = form.email.trim()
  errors.email = EMAIL_SHAPE.test(email) ? '' : t('users.emailInvalid')
  errors.roles = form.roles.length ? '' : t('users.rolesNeeded')
  if (errors.email) return emailField.value?.focus()
  if (errors.roles) return
  const answer = await create.send<{ invitation: Invitation }>('POST', '/api/admin/users', { email, name: form.name.trim(), roles: [...form.roles] }, t('users.createdDone', { email }))
  if (!answer) return
  // The notice takes the focus when it appears; the form closes without moving it back to the button.
  invitation.value = { email, invitation: answer.invitation }
  adding.value = false
  Object.assign(form, { email: '', name: '', roles: ['operator'] })
  await reload()
}
</script>

<template>
  <div class="page">
    <PageHead :title="t('users.title')" :lead="t('users.lead')">
      <template v-if="state === 'ready'" #actions>
        <button ref="opener" type="button" class="button button-primary" data-action="new-user" :aria-expanded="adding" aria-controls="new-user" @click="adding ? close() : open()">
          <AppIcon name="plus" />{{ t('users.create') }}
        </button>
      </template>
    </PageHead>

    <!-- Outside the list's own state: a failed re-read of the list must not take the link away. -->
    <InvitationNotice v-if="invitation" :key="invitation.invitation.url" :email="invitation.email" :invitation="invitation.invitation" @close="invitation = null" />

    <ViewState v-if="state !== 'ready'" :state="state" @retry="reload" />
    <template v-else-if="data">

      <section v-show="adding" id="new-user" class="panel stack" aria-labelledby="new-user-title">
        <h2 id="new-user-title">{{ t('users.create') }}</h2>
        <p class="muted">{{ t('users.createText') }}</p>
        <ActionFailure :failure="create.failure.value" :hint="t('users.createUnanswered')" @check="checkAgain" />
        <form class="form form-narrow" method="post" novalidate data-form="new-user" @submit.prevent="submit">
          <div class="field">
            <label for="new-user-email">{{ t('login.email') }}</label>
            <input id="new-user-email" ref="emailField" v-model="form.email" class="input" name="email" type="email" autocomplete="off" autocapitalize="none" spellcheck="false" required :aria-invalid="errors.email ? 'true' : undefined" :aria-describedby="errors.email ? 'new-user-email-error' : undefined" />
            <span v-if="errors.email" id="new-user-email-error" class="field-error"><AppIcon name="alert" />{{ errors.email }}</span>
          </div>
          <div class="field">
            <label for="new-user-name">{{ t('users.name') }}</label>
            <input id="new-user-name" v-model="form.name" class="input" name="name" type="text" autocomplete="off" aria-describedby="new-user-name-hint" />
            <span id="new-user-name-hint" class="field-hint">{{ t('users.nameHint') }}</span>
          </div>
          <RoleChecks v-model="form.roles" :legend="t('users.roles')" :error="errors.roles" />
          <div class="button-row">
            <button class="button button-primary" type="submit" :aria-disabled="create.busy.value">{{ t('users.createButton') }}</button>
            <button class="button" type="button" @click="close">{{ t('common.cancel') }}</button>
          </div>
        </form>
      </section>

      <FilterForm :list="list" :label="t('users.filters')">
        <template #default="{ form: filter }">
          <FieldText v-model="filter.q" name="q" type="search" :label="t('users.filter')" :span="2" />
          <FieldSelect v-model="filter.role" name="role" :label="t('users.role')" :options="roles" />
          <FieldSelect v-model="filter.state" name="state" :label="t('users.status')" :options="states" />
        </template>
      </FilterForm>

      <div v-if="shown.length" class="table-wrap">
        <table class="data-table" :aria-busy="busy">
          <caption>{{ t('users.caption', { count: n(total) }) }}</caption>
          <thead>
            <tr>
              <SortHeader :list="list" column="name" :label="t('users.name')" />
              <SortHeader :list="list" column="email" :label="t('login.email')" />
              <th scope="col">{{ t('users.roles') }}</th>
              <th scope="col">{{ t('users.status') }}</th>
              <SortHeader :list="list" column="created" :label="t('users.created')" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="user in shown" :key="user.id" :data-user="user.id">
              <th scope="row" class="cell-text" :data-label="t('users.name')">
                <span class="cell-stack">
                  <NuxtLink :to="`/admin/users/${segment(user.id)}`">{{ user.name }}</NuxtLink>
                  <span v-if="session.me.value?.id === user.id" class="tag">{{ t('users.you') }}</span>
                </span>
              </th>
              <td class="cell-text" :data-label="t('login.email')">{{ user.email }}</td>
              <td :data-label="t('users.roles')">
                <span v-if="user.roles.length" class="tags"><span v-for="role in user.roles" :key="role" class="tag">{{ label('role', role) }}</span></span>
                <NoValue v-else />
              </td>
              <td :data-label="t('users.status')"><StateBadge group="userState" :value="userStateOf(user)" /></td>
              <td :data-label="t('users.created')"><TimeUtc :value="user.createdAt" minutes /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <ListEmpty v-else-if="total === 0" :list="list" :empty="t('users.empty')" />
      <ListPagination :list="list" :total="total" :page="list.page.value" :limit="list.limit.value" :shown="shown.length" />
      <p v-if="shown.length" class="muted">{{ t('common.timesUtc') }}</p>
    </template>
  </div>
</template>
