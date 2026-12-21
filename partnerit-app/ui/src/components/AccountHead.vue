<script setup lang="ts">
// Who is signed in, over the entries of the top bar's Menu (job-9etl; before, the account had a menu of its own at the
// end of the bar): the account's display name (its id when it has none; a long name wraps, components.css), its roles
// and the PartnerIT core it is signed in on, or the core it was signed in through after a single sign-on. "Log out" is
// the Menu's last entry. The standalone work mode has no account, so nothing stands here; the status bar says the mode.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { accountName, accountRoles, accountCore } from '../account-text'
import { app } from '../state'

const { t, te } = useI18n()
const account = computed(() => app.state?.account ?? null)
const roles = computed(() => accountRoles(t, te))
const coreLine = computed(() => accountCore(t))
</script>

<template>
  <div v-if="account" class="menu-head" data-testid="account">
    <span>{{ t('account.signedIn', { id: accountName() }) }}</span>
    <span class="muted" data-testid="account-roles">{{ roles }}</span>
    <span v-if="coreLine" class="muted" data-testid="account-core">{{ coreLine }}</span>
  </div>
</template>
