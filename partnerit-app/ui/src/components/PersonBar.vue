<script setup lang="ts">
// The bar over the person's own session in its tab (design `direct-connect.md` 6.4, 7.6 and 15): whose it is, in words
// with an icon, never by colour alone. "Your session": only the person's keys reach it and no agent can use it. "<agent>
// asks for this session": the question is right under the bar (HandoverQuestion.vue). "With <agent>": the person
// handed it over and watches; Take control and Give back control (a short intervention: the agent waits and keeps the session)
// and Take back (the hand-over ends, the person's keys work again). There is no "Hand over" (owner's decision 3).
// Used by the terminal of a person's SSH session or console (whose own marks and tools go into the slot) and by the bars of a person's desktop and web page.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type SessionRow } from '../api'
import { personApi, personState, type PersonKind } from '../person-sessions'
import { holderWords } from '../person-text'
import { errorText } from '../text'
import { withKeys } from '../keyboard'
import Icon from './ui/Icon.vue'

/** `back`: the keyboard is in the other of two tabs, and the shortcut that brings it here. */
const props = defineProps<{ row: SessionRow; kind: PersonKind; embedded?: boolean; back?: string | null }>()
const emit = defineEmits<{ pause: []; resume: []; returned: [] }>()
const { t, te } = useI18n()
const state = computed(() => personState(props.row))
const agent = computed(() => holderWords(t, state.value === 'delegated' ? props.row.person?.delegate : props.row.person?.request, props.row.core))
const problem = ref<string | null>(null)

async function takeBack(): Promise<void> {
  problem.value = null
  try {
    await personApi.takeBack(props.kind, props.row.name, props.row.core ?? null)
    emit('returned')
  } catch (e) {
    problem.value = errorText(t, te, asApiError(e))
  }
}
</script>

<template>
  <component :is="embedded ? 'span' : 'div'" class="person-bar" :class="{ 'term-bar': !embedded }" :data-tone="state === 'delegated' ? 'warning' : state === 'requested' ? 'info' : 'neutral'" data-testid="person-bar" :data-state="state">
    <template v-if="state === 'yours'">
      <Icon name="user" />
      <span class="term-bar-text" data-testid="person-yours"><strong>{{ t('person.bar.yoursTitle') }}</strong> {{ t(`person.bar.yours.${kind}`, { name: row.name }) }}</span>
      <slot />
    </template>
    <template v-else-if="state === 'requested'">
      <Icon name="message" />
      <span class="term-bar-text" data-testid="person-requested"><strong>{{ t('person.bar.requestedTitle') }}</strong> {{ t('person.bar.requested') }}</span>
      <slot />
    </template>
    <template v-else>
      <Icon name="agent" />
      <span class="term-bar-text" data-testid="person-delegated">
        <strong>{{ t('person.bar.delegatedTitle', { agent }) }}</strong>
        {{ row.paused ? (back ? `${t('person.bar.pausedAside')} ${t('split.keyboardOther', { back })}` : t(`person.bar.paused.${kind}`)) : t(`person.bar.delegated.${kind}`, { name: row.name }) }}
      </span>
      <span class="term-bar-end person-bar-actions">
        <slot />
        <button v-if="!row.paused" v-tip="withKeys(t('sessions.control.take'), 'desktopControl')" type="button" class="btn btn-sm" data-testid="person-pause" aria-keyshortcuts="Control+Shift+D" @click="emit('pause')"><Icon name="keyboard" />{{ t('sessions.control.take') }}</button>
        <button v-else v-tip="withKeys(t('sessions.control.giveBack'), 'desktopControl')" type="button" class="btn btn-sm" data-testid="person-resume" aria-keyshortcuts="Control+Shift+D" @click="emit('resume')"><Icon name="play" />{{ t('sessions.control.giveBack') }}</button>
        <button type="button" class="btn btn-sm btn-primary" data-testid="person-take-back" @click="takeBack()"><Icon name="arrowLeft" />{{ t('person.takeBack') }}</button>
      </span>
    </template>
    <span v-if="problem" class="person-bar-problem" role="alert" data-testid="person-problem"><Icon name="alert" />{{ problem }}</span>
  </component>
  <p v-if="row.person?.host_differs && !embedded" class="term-bar" data-tone="danger" role="alert" data-testid="person-host-differs"><Icon name="alert" /><span class="term-bar-text">{{ t('person.hostDiffers') }}</span></p>
  <p v-else-if="row.person?.host_key === 'unverified' && !embedded" class="term-bar" data-tone="warning" data-testid="person-host-unverified"><Icon name="fingerprint" /><span class="term-bar-text">{{ t('person.hostUnverified') }}</span></p>
</template>
