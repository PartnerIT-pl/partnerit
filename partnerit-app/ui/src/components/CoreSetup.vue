<script setup lang="ts">
// The screen shown when the window has no PartnerIT core: none was found on this computer and none is registered
// (`app_state.screen` `core_setup`). On the first step it says why; it holds the registration (CoreRegister.vue); once a core is on the
// list the window links it and the screen goes by itself. The settings stay reachable under it, as on the login
// screen: the work mode can be changed from here too.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ui } from '../panels'
import { watchScrollEnds } from '../scroll-ends'
import CoreRegister from './CoreRegister.vue'
import BrandLockup from './ui/BrandLockup.vue'
import Icon from './ui/Icon.vue'

const { t } = useI18n()
/** The registration shows its first step. Later steps start with their own title. */
const first = ref(true)
const main = ref<HTMLElement | null>(null)
let stopWatching: (() => void) | null = null
// The registration's buttons stay in view at the end of the window; a long step fades out on them, as in a dialog.
onMounted(() => (stopWatching = watchScrollEnds(main.value!.parentElement!)))
onBeforeUnmount(() => stopWatching?.())
</script>

<template>
  <main ref="main" class="center-screen core-setup" data-testid="core-setup">
    <div class="core-column">
      <header class="mode-head">
        <p class="mode-brand"><BrandLockup /><span class="visually-hidden">{{ t('app.title') }}</span></p>
        <p v-if="first" class="muted" data-testid="core-setup-why">{{ t('cores.setup_none') }}</p>
      </header>
      <CoreRegister activate @first="first = $event" />
      <div class="login-foot">
        <p class="field-hint">{{ t('cores.setup_settings') }}</p>
        <button type="button" class="btn btn-quiet btn-sm" data-testid="settings-entry" aria-haspopup="dialog" @click="ui.settingsOpen = true">
          <Icon name="sliders" />{{ t('settings.entry') }}
        </button>
      </div>
    </div>
  </main>
</template>
