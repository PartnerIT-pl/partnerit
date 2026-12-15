<script setup lang="ts">
// The bar over the person's own session in its tab (design `direct-connect.md` 6.4, 7.6 and 15): whose it is, in words
// with an icon, never by colour alone. "Your session": only the person's keys reach it and no agent can use it. "<agent>
// asks for this session": the question is right under the bar (HandoverQuestion.vue). "With <agent>": the person
// handed it over and watches; Pause the agent (the existing pause: a short intervention, the agent keeps the session)
// and Take back (the hand-over ends, the person's keys work again). There is no "Hand to an agent" (owner's decision 3).
// Used by the terminal of a person's SSH session and by the bars of a person's desktop and web page.
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError, type SessionRow } from '../api'
import { personApi, personState, type PersonKind } from '../person-sessions'
import { holderWords } from '../person-text'
import { errorText } from '../text'
import Icon from './ui/Icon.vue'

const props = defineProps<{ row: SessionRow; kind: PersonKind; embedded?: boolean }>()
const emit = defineEmits<{ pause: []; resume: [] }>()
const { t, te } = useI18n()
const state = computed(() => personState(props.row))
const agent = computed(() => holderWords(t, state.value === 'delegated' ? props.row.person?.delegate : props.row.person?.request, props.row.core))
const problem = ref<string | null>(null)

async function takeBack(): Promise<void> {
  problem.value = null
  try {
    await personApi.takeBack(props.kind, props.row.name, props.row.core ?? null)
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
    </template>
    <template v-else-if="state === 'requested'">
      <Icon name="message" />
      <span class="term-bar-text" data-testid="person-requested"><strong>{{ t('person.bar.requestedTitle', { agent }) }}</strong> {{ t('person.bar.requested') }}</span>
    </template>
    <template v-else>
      <Icon name="agent" />
      <span class="term-bar-text" data-testid="person-delegated">
        <strong>{{ t('person.bar.delegatedTitle', { agent }) }}</strong>
        {{ row.paused ? t(`person.bar.paused.${kind}`) : t(`person.bar.delegated.${kind}`, { name: row.name }) }}
      </span>
      <span class="term-bar-end person-bar-actions">
        <button v-if="!row.paused" type="button" class="btn btn-sm" data-testid="person-pause" @click="emit('pause')"><Icon name="pause" />{{ t('person.bar.pause') }}</button>
        <button v-else type="button" class="btn btn-sm" data-testid="person-resume" @click="emit('resume')"><Icon name="play" />{{ t('person.bar.resume') }}</button>
        <button type="button" class="btn btn-sm btn-primary" data-testid="person-take-back" @click="takeBack()"><Icon name="arrowLeft" />{{ t('person.takeBack') }}</button>
      </span>
    </template>
    <span v-if="problem" class="person-bar-problem" role="alert" data-testid="person-problem"><Icon name="alert" />{{ problem }}</span>
  </component>
  <p v-if="row.person?.host_differs && !embedded" class="term-bar" data-tone="danger" role="alert" data-testid="person-host-differs"><Icon name="alert" /><span class="term-bar-text">{{ t('person.hostDiffers') }}</span></p>
</template>
