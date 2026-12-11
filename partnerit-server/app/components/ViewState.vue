<script setup lang="ts">
// What a view shows in the place of its content while there is none: it is loading, the server refused the role, the
// record does not exist, the server did not accept a parameter, or the server did not answer. The refusal is the
// server's (403): the pages never work a role out themselves, so this text is the only place that names roles.
import type { RouteLocationRaw } from 'vue-router'
import type { ApiState } from '~/composables/useApi'
import type { ServerRefusal } from '~/utils/server-answer'

defineProps<{
  state: ApiState
  /** The server's refusal of a parameter it did not accept. */
  detail?: ServerRefusal | string | null
  /** Where the filters are cleared (a list), offered next to a refused parameter. */
  cleared?: RouteLocationRaw
  /** Where the visitor goes from a record that does not exist. */
  back?: { to: RouteLocationRaw; label: string }
}>()
defineEmits<{ retry: [] }>()

const { t } = useI18n()
const route = useRoute()
const session = useSession()
const label = useLabel()
const id = useId()
const roleNames = (roles: readonly string[]) => roles.map((role) => label('role', role)).join(', ')
const needed = computed(() => roleNames(rolesOf(route.path)))
const mine = computed(() => roleNames(session.me.value?.roles ?? []))
const open = computed(() => navFor(session.me.value?.roles ?? []))
</script>

<template>
  <p v-if="state === 'loading'" class="loading">
    <progress class="spinner" :aria-label="t('common.loading')" />
    <span aria-hidden="true">{{ t('common.loading') }}</span>
  </p>

  <section v-else-if="state === 'refused'" class="view-state" :aria-labelledby="id" data-state="refused">
    <h2 :id="id"><AppIcon name="ban" />{{ t('state.refused.title') }}</h2>
    <p>{{ t('state.refused.needs', { roles: needed }) }}</p>
    <p v-if="session.me.value">{{ mine ? t('state.refused.yours', { name: session.me.value.name, roles: mine }) : t('state.refused.noRole', { name: session.me.value.name }) }}</p>
    <p>{{ t('state.refused.server') }}</p>
    <ul v-if="open.length" class="view-links">
      <li v-for="item in open" :key="item.to"><NuxtLink :to="item.to">{{ t(item.label) }}</NuxtLink></li>
    </ul>
  </section>

  <section v-else-if="state === 'missing'" class="view-state" :aria-labelledby="id" data-state="missing">
    <h2 :id="id"><AppIcon name="question" />{{ t('state.missing.title') }}</h2>
    <p>{{ t('state.missing.text') }}</p>
    <p v-if="back"><NuxtLink :to="back.to">{{ back.label }}</NuxtLink></p>
  </section>

  <section v-else-if="state === 'invalid'" class="view-state" :aria-labelledby="id" data-state="invalid">
    <h2 :id="id"><AppIcon name="alert" />{{ t('state.invalid.title') }}</h2>
    <p>{{ serverAnswer(detail) ? t('state.invalid.text') : t('state.invalid.plain') }}</p>
    <ServerAnswer :refusal="detail" />
    <p v-if="cleared"><NuxtLink class="button" :to="cleared">{{ t('filters.clear') }}</NuxtLink></p>
  </section>

  <section v-else-if="state === 'error'" class="view-state" :aria-labelledby="id" data-state="error">
    <h2 :id="id"><AppIcon name="alert" />{{ t('state.error.title') }}</h2>
    <p>{{ t('state.error.text') }}</p>
    <p><button type="button" class="button" @click="$emit('retry')">{{ t('common.retry') }}</button></p>
  </section>
</template>
