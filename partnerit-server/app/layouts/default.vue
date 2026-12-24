<script setup lang="ts">
// The shell of the signed-in area: one bar with the product name, the views the visitor's role can use and the
// account, then the view. The links are drawn from the roles the server reports (GET /api/me); they are a convenience,
// not a guard: every view asks its own endpoint and shows the server's refusal.
const { t } = useI18n()
const route = useRoute()
const session = useSession()
const label = useLabel()
const items = computed(() => navFor(session.me.value?.roles ?? []))
const menu = ref<HTMLElement | null>(null)
const account = ref<HTMLElement | null>(null)
const signOutButton = ref<HTMLButtonElement | null>(null)
const leaving = ref(false)
const stayed = ref(false)
const { alert } = useAnnounce()

async function signOut() {
  if (leaving.value) return
  leaving.value = true
  stayed.value = false
  if (await session.signOut()) return
  leaving.value = false
  stayed.value = true
  alert(t('shell.signOutFailed'))
  // The notice pushes the button down; at a large text size it would leave the panel's view.
  await nextTick()
  signOutButton.value?.scrollIntoView({ block: 'nearest' })
}

onMounted(() => void session.ensure())

/** The link of the open view is the current page; the link of the section an open detail view belongs to is current too. */
function current(to: string): 'page' | 'true' | undefined {
  if (route.path === to) return 'page'
  return route.path.startsWith(`${to}/`) ? 'true' : undefined
}

function closePanels() {
  for (const panel of [menu.value, account.value]) {
    try {
      if (panel?.matches(':popover-open')) panel.hidePopover()
    } catch {
      // A browser without the popover attribute has nothing to close: the lists are simply part of the bar.
    }
  }
}

// After a move to another view the focus goes to its heading; a change of filters or of the page keeps the focus where
// it is (on the control that was used), and the result is announced through the live region instead.
let lastPath = route.path
const unhook = useNuxtApp().hook('page:finish', () => {
  if (route.path === lastPath) return
  lastPath = route.path
  closePanels()
  void nextTick(() => document.getElementById('page-title')?.focus())
})
onBeforeUnmount(unhook)
watch(() => route.fullPath, closePanels)
</script>

<template>
  <div class="app">
    <a class="skip-link" href="#main">{{ t('shell.skip') }}</a>
    <header class="app-header">
      <NuxtLink class="app-name" to="/"><BrandLockup /><span class="visually-hidden">{{ t('app.name') + ' ' }}</span><small>{{ t('app.server') }}</small></NuxtLink>
      <nav class="primary-nav" :aria-label="t('shell.primary')">
        <button v-if="items.length" type="button" class="button nav-toggle" popovertarget="primary-menu"><AppIcon name="menu" />{{ t('shell.menu') }}</button>
        <ul id="primary-menu" ref="menu" class="nav-list popover" popover>
          <li v-for="item in items" :key="item.to" :class="{ 'nav-group-start': item.groupStart }">
            <NuxtLink class="nav-link" :to="item.to" :aria-current="current(item.to)">{{ t(item.label) }}</NuxtLink>
          </li>
        </ul>
      </nav>
      <div v-if="session.me.value" class="account">
        <button type="button" class="button button-quiet account-toggle" popovertarget="account-panel">
          <AppIcon name="user" />
          <span class="account-name">{{ session.me.value.name }}</span>
          <AppIcon name="chevron-down" />
        </button>
        <div id="account-panel" ref="account" class="account-panel popover" popover>
          <dl class="account-facts">
            <dt>{{ t('shell.signedInAs') }}</dt>
            <dd>{{ session.me.value.name }}</dd>
            <dt>{{ t('login.email') }}</dt>
            <dd>{{ session.me.value.email }}</dd>
            <dt>{{ t('shell.roles') }}</dt>
            <dd>{{ session.me.value.roles.map((role) => label('role', role)).join(', ') || t('shell.noRole') }}</dd>
          </dl>
          <LanguageForm />
          <div v-if="stayed" class="notice notice-danger account-sign-out" data-sign-out-failed>
            <AppIcon name="alert" />
            <p>{{ t('shell.signOutFailed') }}</p>
          </div>
          <button ref="signOutButton" type="button" class="button account-sign-out" data-action="sign-out" :aria-disabled="leaving" @click="signOut">{{ leaving ? t('shell.signingOut') : t('shell.signOut') }}</button>
        </div>
      </div>
    </header>
    <main id="main" class="app-main" tabindex="-1">
      <div v-if="session.state.value === 'failed'" class="notice notice-danger" role="alert">
        <AppIcon name="alert" />
        <p class="notice-title">{{ t('state.error.title') }}</p>
        <p>{{ t('state.error.text') }}</p>
        <p><button type="button" class="button" @click="session.retry()">{{ t('common.retry') }}</button></p>
      </div>
      <slot />
    </main>
  </div>
</template>
