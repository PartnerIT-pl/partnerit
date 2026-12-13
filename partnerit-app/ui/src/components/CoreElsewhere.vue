<script setup lang="ts">
// The bar of a tab whose core is not the active one (workspace.ts `elsewhere`): an agent's tab, the view of a session
// or a desktop. Its terminal or picture goes on, but its agent's guard and its session's control are told by that
// core's lists, which the window shows for the active core only. The bar names the core and offers to use it: the tab
// then shows its state and controls again. `embedded`: the words and the button only, inside a bar the panel draws.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, coresApi } from '../api'
import { coreErrorText, coreRow, coreShortName } from '../cores'
import Icon from './ui/Icon.vue'

const props = defineProps<{ core: string | null; embedded?: boolean }>()
const { t, te } = useI18n()
const name = computed(() => coreShortName(t, coreRow(props.core) ?? null))
const switching = ref(false)
const problem = ref<string | null>(null)

async function use(): Promise<void> {
  if (switching.value || !props.core) return
  switching.value = true
  problem.value = null
  try {
    await coresApi.activate(props.core)
  } catch (e) {
    problem.value = coreErrorText(t, te, asApiError(e))
  } finally {
    switching.value = false
  }
}
</script>

<template>
  <template v-if="embedded">
    <Icon name="server" />
    <span class="term-bar-text" data-testid="tab-elsewhere" :data-core="core ?? undefined">{{ problem ?? t('cores.elsewhere.text', { core: name }) }}</span>
    <button type="button" class="btn btn-sm term-bar-end" :aria-disabled="switching" data-testid="tab-elsewhere-use" @click="use()">
      <Icon name="play" />{{ switching ? t('cores.list.switching') : t('cores.elsewhere.use', { core: name }) }}
    </button>
  </template>
  <div v-else class="term-bar" :data-tone="problem ? 'danger' : 'neutral'" data-testid="tab-elsewhere" :data-core="core ?? undefined">
    <Icon :name="problem ? 'alert' : 'server'" />
    <span class="term-bar-text">{{ problem ?? t('cores.elsewhere.text', { core: name }) }}</span>
    <button type="button" class="btn btn-sm term-bar-end" :aria-disabled="switching" data-testid="tab-elsewhere-use" @click="use()">
      <Icon name="play" />{{ switching ? t('cores.list.switching') : t('cores.elsewhere.use', { core: name }) }}
    </button>
  </div>
</template>
