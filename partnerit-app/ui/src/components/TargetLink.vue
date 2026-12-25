<script setup lang="ts">
// "Link a cluster or an account" (job-iwj4.6): a context of kubectl, a profile of AWS, a subscription of Azure or a project of
// Google Cloud (job-n7uc, job-ip5j; grouped by provider in the list) that this core has and PartnerIT does
// not know yet becomes a record, at once in a system when the person says so, with the part that belongs to it
// (ScopeFields.vue). Opened from a system's page it also offers what is linked already, because there the question is "what
// belongs to this system"; that only writes down the placement and contacts nothing. Linking contacts the cluster or AWS
// once, and the dialog says it before the press.
//
// Where the registry cannot tell whether the cluster is one it knows (rebuilt, restored from a copy, only the address
// agrees, several fit), nothing was recorded and the dialog becomes the question: what is the same, what differs, what could
// not be read, and what each answer does. No answer is chosen beforehand.
import { computed, nextTick, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { kb } from '../kb'
import type { SystemHead } from '../kb-api'
import { kbErrorText, when } from '../kb-text'
import { afterLink, anyTool, cloudName, emptyScope, kindText, placementIn, placeTarget, readScope, refusedField, scopeWord, targets, type Provider, type ScopeErrors } from '../targets'
import { loginCommandIn } from '../web-ways'
import { targetsApi, type Decision, type FreeContext, type FreeProfile, type LinkAnswer, type TargetKind, type TargetRow } from '../targets-api'
import ScopeFields from './ScopeFields.vue'
import ApproveButton from './ui/ApproveButton.vue'
import CopyCommand from './ui/CopyCommand.vue'
import FormField from './ui/FormField.vue'
import { systemOption } from '../system-place'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'
import PlainText from './ui/PlainText.vue'
import PickField, { type PickGroup } from './ui/PickField.vue'
import ScrollArea from './ui/ScrollArea.vue'

const props = defineProps<{ system: Pick<SystemHead, 'id' | 'name'> | null; /** A linked context whose cluster is not certain. */ context: { context: string; config: string } | null }>()
const emit = defineEmits<{ cancel: []; linked: [answer: Extract<LinkAnswer, { state: 'linked' }>]; placed: [row: TargetRow, system: Pick<SystemHead, 'id' | 'name'>] }>()
const { t, te } = useI18n()
const form = ref<HTMLFormElement | null>(null)

// ---- what can be chosen

const contexts = computed(() => targets.view?.contexts_free ?? [])
const profiles = computed(() => targets.view?.profiles_free ?? [])
const PROVIDERS: Provider[] = ['aws', 'azure', 'gcp']
/** The id of a subscription or a project that is shown by its name. */
const idBeside = (p: FreeProfile) => (p.label && p.label !== p.profile ? p.profile : null)
/** The programs the files are of, by their configuration's tool. */
const TOOL: Record<string, string> = { kubeconfig: 'kubectl', aws: 'aws', az: 'az', gcloud: 'gcloud' }
const records = computed(() => (props.system ? (targets.view?.records ?? []).filter((r) => !placementIn(r, props.system!.id)) : []))
const nothing = computed(() => !props.context && !contexts.value.length && !profiles.value.length && !records.value.length)
/** Two files may have a context of one name: then the file tells them apart. */
const twice = (list: { name: string }[], name: string) => list.filter((x) => x.name === name).length > 1
const contextLabel = (c: { context: string; config: string }) => (twice(contexts.value.map((x) => ({ name: x.context })), c.context) ? `${c.context} (${c.config})` : c.context)

// A choice is known by what it is, not by its place: the lists are read again while the dialog is open (an agent may link
// one of them), and the choice must not become its neighbour.
const contextKey = (c: FreeContext) => `c:${JSON.stringify([c.config, c.context])}`
const profileKey = (p: FreeProfile) => `p:${JSON.stringify([p.provider, p.config, p.profile])}`
const recordKey = (r: TargetRow) => `r:${r.record_id}`

/** Everything that can be chosen, searched by name and id (an AWS profile also by its account's number). */
const groups = computed<PickGroup[]>(() =>
  [
    { key: 'contexts', label: t('targets.link.contexts'), items: contexts.value.map((c) => ({ value: contextKey(c), text: contextLabel(c), detail: c.server, search: c.config })) },
    ...PROVIDERS.map((p) => ({
      key: p,
      label: t(`targets.link.group.${p}`),
      items: profiles.value.filter((x) => (x.provider ?? 'aws') === p).map((x) => ({ value: profileKey(x), text: x.label || x.profile, detail: p === 'aws' ? x.account : idBeside(x), mark: x.disabled ? t('targets.link.disabled') : null, search: x.profile })),
    })),
    { key: 'known', label: t('targets.link.known'), items: records.value.map((r) => ({ value: recordKey(r), text: r.label, detail: kindText(t, r.kind, r.provider), search: r.addresses.join(' ') })) },
  ].filter((g) => g.items.length),
)

// The first thing that can be chosen stands in the field, so what it is shows at once under it.
const pick = ref(contexts.value[0] ? contextKey(contexts.value[0]) : profiles.value[0] ? profileKey(profiles.value[0]) : records.value[0] ? recordKey(records.value[0]) : '')
/** Something is typed in the field and nothing is taken for it. */
const searching = ref(false)
const chosen = computed((): { context?: FreeContext; profile?: FreeProfile; record?: TargetRow } => ({
  context: contexts.value.find((c) => contextKey(c) === pick.value),
  profile: profiles.value.find((p) => profileKey(p) === pick.value),
  record: records.value.find((r) => recordKey(r) === pick.value),
}))
const kind = computed<TargetKind>(() => (props.context || chosen.value.context ? 'cluster' : chosen.value.profile ? 'cloud_account' : (chosen.value.record?.kind ?? 'cluster')))

/** The provider of the account chosen; null for a cluster. */
const provider = computed<Provider | null>(() => (kind.value === 'cluster' ? null : (chosen.value.profile?.provider ?? chosen.value.record?.provider ?? 'aws')))
const scopeFields = ref<InstanceType<typeof ScopeFields> | null>(null)
const f = reactive({ name: '', region: '', system: props.system?.id ?? '' })
const scope = ref(emptyScope())
const system = computed(() => props.system ?? kb.systems.find((s) => s.id === f.system) ?? null)
const errors = reactive({ what: null as string | null, region: null as string | null, scope: {} as ScopeErrors })
const problem = ref<string | null>(null)
/** The command that signs in, when the login stopped the link. */
const login = ref<string | null>(null)
const busy = ref(false)

function changed(): void {
  errors.what = null
  errors.region = null
  errors.scope = {}
  problem.value = null
  login.value = null
}
function picked(value: string): void {
  pick.value = value
  changed()
  scope.value = emptyScope()
}

// ---- the question

const question = ref<Extract<LinkAnswer, { state: 'undecided' }> | null>(null)
const answer = ref<string | null>(null)
const answerError = ref<string | null>(null)
const askedNames = computed(() => question.value?.records.map((r) => r.label).join(', ') ?? '')
const evidence = (names: string[]) => names.map((n) => (te(`targets.question.what.${n}`) ? t(`targets.question.what.${n}`, { address: question.value!.details.address, name: askedNames.value }) : n)).join(', ')
/** The question's sentence. A cluster with a known identity is at a new address, or at one the record has already: then it is a
 *  loopback address, which can lead to another cluster each time (crates/systems/src/cluster.rs). */
const lead = computed(() => {
  const d = question.value?.details
  return !d ? '' : d.reason === 'restored_copy' && !d.differs.includes('address') ? 'restored_copy_known' : d.reason
})
/** What the check found, by its heading. An authority that was read but has none to be compared with confirms nothing, which
 *  is not the same as one the account may not read. */
const found = computed(() => {
  const d = question.value?.details
  if (!d) return []
  const alone = d.reason === 'restored_copy' && ![...d.same, ...d.differs, ...d.not_read].includes('authority')
  return [
    { key: 'same', names: d.same },
    { key: 'differs', names: d.differs },
    { key: 'not_read', names: d.not_read },
    { key: 'not_confirmed', names: alone ? ['authority_unconfirmed'] : [] },
  ].filter((x) => x.names.length)
})

async function focusError(): Promise<void> {
  await nextTick()
  form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
}

/** `~/…` and plain names need no quotes in a shell. */
const word = (s: string) => (/^[\w@%+=:,./~-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`)

async function submit(): Promise<void> {
  if (busy.value || nothing.value) return
  changed()
  let decision: Decision | undefined
  if (question.value) {
    answerError.value = answer.value ? null : t('targets.question.needed')
    if (!answer.value) return focusError()
    decision = answer.value === 'another' ? { choice: 'another' } : { choice: 'same', recordId: answer.value }
  }
  const { context, profile, record } = props.context ? { context: props.context, profile: undefined, record: undefined } : chosen.value
  // What is typed is not a choice, and the one before it is not what the person sees.
  if (!props.context && (searching.value || !(context || profile || record))) {
    errors.what = t('targets.link.whatNeeded')
    return focusError()
  }
  // Only a profile of AWS needs a region; a subscription and a project have none of their own.
  if (profile && (profile.provider ?? 'aws') === 'aws' && !profile.region && !f.region.trim()) errors.region = t('targets.link.regionNeeded')
  scopeFields.value?.commit()
  const said = system.value && !props.context ? readScope(t, kind.value, scope.value, provider.value) : null
  if (said) errors.scope = said.errors
  if (errors.region || (said && !said.scope)) return focusError()
  busy.value = true
  const place = system.value && said?.scope ? { systemId: system.value.id, scope: said.scope } : {}
  const name = f.name.trim() ? { name: f.name.trim() } : {}
  try {
    if (record) return emit('placed', await placeTarget(record.record_id, system.value!.id, said!.scope!), system.value!)
    const done = await afterLink(
      profile
        ? await targetsApi.linkProfile({ provider: profile.provider ?? 'aws', profile: profile.profile, ...(profile.region || (profile.provider ?? 'aws') !== 'aws' ? {} : { region: f.region.trim() }), ...name, ...place })
        : await targetsApi.linkContext({ context: context!.context, config: context!.config, ...name, ...place, ...(decision ? { decision } : {}) }),
    )
    if (done.state === 'linked') return emit('linked', done)
    question.value = done
    answer.value = null
    await nextTick()
    form.value?.querySelector<HTMLElement>('[data-testid=target-question-title]')?.focus()
  } catch (e) {
    const err = asApiError(e)
    // A refusal about one field of the scope stands under it, as the form's own errors do; any other one under the form.
    const field = refusedField(err)
    if (field) {
      errors.scope = { [field]: kbErrorText(t, te, err) }
      void focusError()
    } else problem.value = kbErrorText(t, te, err)
    if (err.code === 'target_login_expired' || err.code === 'target_needs_person') login.value = loginFor(err.code === 'target_login_expired', String((err.data as { message?: string } | undefined)?.message ?? ''), profile)
  } finally {
    busy.value = false
  }
}

/** The command that renews the login a link stopped at: the core's own sentence names it for Azure and Google Cloud
 *  (web-ways.ts `loginCommandIn`); otherwise the provider's usual command, or the one that reads the context once. */
function loginFor(expired: boolean, message: string, profile: { provider?: Provider; profile: string; login: string } | undefined): string {
  const said = loginCommandIn(message)
  if (said) return said
  if (profile?.provider === 'azure') return expired ? 'az login' : `az account show --subscription ${word(profile.profile)}`
  if (profile?.provider === 'gcp') return expired ? 'gcloud auth login' : `gcloud projects describe ${word(profile.profile)}`
  if (profile) return profile.login === 'sso' ? `aws sso login --profile ${word(profile.profile)}` : `aws --profile ${word(profile.profile)} sts get-caller-identity`
  const c = (props.context ?? chosen.value.context)!
  return `kubectl ${c.config === '~/.kube/config' ? '' : `--kubeconfig ${word(c.config)} `}--context ${word(c.context)} version`
}

const title = computed(() => (question.value ? t('targets.question.title') : props.context ? t('targets.link.titleAgain', { context: props.context.context }) : props.system ? t('targets.link.titleIn', { system: props.system.name }) : t('targets.link.title')))
const action = computed(() =>
  question.value ? t('targets.question.ok') : chosen.value.record && !props.context ? t('targets.place.ok', { system: props.system?.name ?? '' }) : t(props.context ? 'targets.link.okAgain' : `targets.link.ok${scopeWord(kind.value, provider.value)}`),
)
</script>

<template>
  <ModalDialog labelledby="target-link-title" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <form ref="form" class="modal-body target-link" novalidate data-testid="target-link" :data-step="question ? 'question' : 'form'" :data-reason="question?.details.reason" @submit.prevent="submit()">
      <div class="modal-head">
        <Icon :name="kind === 'cluster' ? 'cluster' : 'cloud'" />
        <h2 id="target-link-title" tabindex="-1" data-testid="target-question-title"><PlainText :text="title" /></h2>
      </div>

      <ScrollArea v-if="question" :label="title">
        <p data-testid="target-question-lead"><PlainText :text="t(`targets.question.lead.${lead}`, { name: askedNames })" /></p>
        <dl v-if="found.length" class="facts" data-testid="target-question-evidence">
          <template v-for="x in found" :key="x.key">
            <dt>{{ t(`targets.question.${x.key}`) }}</dt>
            <dd :data-testid="`target-question-${x.key}`"><PlainText :text="evidence(x.names)" /></dd>
          </template>
        </dl>
        <fieldset class="host-choices" :aria-describedby="answerError ? 'target-question-error' : undefined">
          <legend><PlainText :text="t('targets.question.legend', { context: question.context })" /></legend>
          <div v-for="r in question.records" :key="r.record_id" class="host-choice" :data-checked="answer === r.record_id">
            <label class="choice"><input v-model="answer" type="radio" name="target-answer" :value="r.record_id" :aria-invalid="answerError ? true : undefined" data-testid="target-answer-same" @change="answerError = null" /><span>{{ t('targets.question.same_as', { name: r.label }) }}</span></label>
            <div class="host-choice-body">
              <p class="field-hint"><PlainText :text="t('targets.question.sameHint', { systems: r.systems.map((p) => p.system.name).join(', ') || t('kb.host.inNoSystem'), time: r.ways[0]?.verified_at ? when(r.ways[0].verified_at) : t('targets.question.never') })" /></p>
            </div>
          </div>
          <div class="host-choice" :data-checked="answer === 'another'">
            <label class="choice"><input v-model="answer" type="radio" name="target-answer" value="another" data-testid="target-answer-another" @change="answerError = null" /><span>{{ t('targets.question.another') }}</span></label>
            <div class="host-choice-body"><p class="field-hint"><PlainText :text="t('targets.question.anotherHint', { name: askedNames })" /></p></div>
          </div>
        </fieldset>
        <p v-if="answerError" id="target-question-error" class="field-error" role="alert" data-testid="target-question-error"><Icon name="alert" /><span>{{ answerError }}</span></p>
        <p class="field-hint">{{ t('targets.question.nothingYet') }}</p>
      </ScrollArea>

      <ScrollArea v-else :label="title">
        <p v-if="nothing" data-testid="target-link-nothing">{{ t(anyTool() ? 'targets.link.nothing' : 'targets.link.noTool') }}</p>
        <template v-else>
          <p data-testid="target-link-contact">{{ t(context ? 'targets.link.leadAgain' : chosen.record ? 'targets.link.leadKnown' : `targets.link.lead${scopeWord(kind, provider)}`, { cloud: cloudName(t, provider) }) }}</p>
          <template v-if="!context">
            <FormField id="target-link-what" :label="t(system && props.system && records.length ? 'targets.link.whatAny' : 'targets.link.what')" :hint="t('targets.link.whatHint')" :error="errors.what" error-testid="target-link-what-error">
              <template #default="{ describedby, invalid }">
                <PickField id="target-link-what" :model-value="pick" :groups="groups" :label="t('targets.link.what')" name="target" autofocus :describedby="[describedby, !searching && 'target-link-details'].filter(Boolean).join(' ')" :invalid="invalid" testid="target-link-what" @update:model-value="picked" @update:pending="searching = $event; errors.what = null" />
              </template>
            </FormField>
            <p v-if="!searching" id="target-link-details" class="access-meta" data-testid="target-link-details">
              <template v-if="chosen.context">
                <span v-if="chosen.context.server"><code>{{ chosen.context.server }}</code></span>
                <span v-if="chosen.context.namespace">{{ t('targets.link.namespace', { name: chosen.context.namespace }) }}</span>
                <span><code>{{ chosen.context.config }}</code></span>
              </template>
              <template v-else-if="chosen.profile">
                <span>{{ kindText(t, 'cloud_account', chosen.profile.provider) }}</span>
                <span v-if="chosen.profile.disabled" class="badge" data-tone="neutral" data-testid="target-link-disabled">{{ t('targets.link.disabled') }}</span>
                <span v-if="idBeside(chosen.profile)"><code>{{ chosen.profile.profile }}</code></span>
                <!-- For Azure the core sends the subscription's own id here, which stands beside already. -->
                <span v-if="chosen.profile.account && chosen.profile.account !== chosen.profile.profile">{{ t('targets.link.account', { id: chosen.profile.account }) }}</span>
                <span v-if="chosen.profile.role">{{ t('targets.link.role', { name: chosen.profile.role }) }}</span>
                <span v-if="chosen.profile.region">{{ t('targets.way.region', { region: chosen.profile.region }) }}</span>
                <span v-if="te(`targets.login.${chosen.profile.login}`)">{{ t(`targets.login.${chosen.profile.login}`) }}</span>
                <span><code>{{ chosen.profile.config }}</code></span>
              </template>
              <template v-else-if="chosen.record">
                <span>{{ kindText(t, chosen.record.kind, chosen.record.provider) }}</span>
                <span v-if="chosen.record.systems.length">{{ t('targets.link.inSystems', { systems: chosen.record.systems.map((p) => p.system.name).join(', ') }) }}</span>
              </template>
            </p>
            <FormField v-if="chosen.profile && (chosen.profile.provider ?? 'aws') === 'aws' && !chosen.profile.region" id="target-link-region" :label="t('targets.link.region')" :hint="t('targets.link.regionHint')" :error="errors.region" error-testid="target-link-region-error">
              <template #default="{ describedby, invalid }">
                <input id="target-link-region" v-model="f.region" class="input" type="text" name="region" autocomplete="off" autocapitalize="none" spellcheck="false" :aria-describedby="describedby" :aria-invalid="invalid" data-testid="target-link-region" @input="changed()" />
              </template>
            </FormField>
            <FormField v-if="!chosen.record" id="target-link-name" :label="t('targets.link.name')" optional :hint="t('targets.link.nameHint', { name: chosen.context?.context ?? chosen.profile?.profile ?? '' })">
              <template #default="{ describedby }">
                <input id="target-link-name" v-model="f.name" class="input" type="text" name="target-name" autocomplete="off" :aria-describedby="describedby" data-testid="target-link-name" />
              </template>
            </FormField>
            <FormField v-if="!props.system && kb.systems.length" id="target-link-system" :label="t('registry.dialog.field.system')" optional>
              <template #default="{ describedby }">
                <span class="select-wrap">
                  <select id="target-link-system" v-model="f.system" class="input" name="system" :aria-describedby="describedby" data-testid="target-link-system" @change="changed()">
                    <option value="">{{ t('kb.host.field.noSystem') }}</option>
                    <option v-for="s in kb.systems" :key="s.id" :value="s.id">{{ systemOption(t, s) }}</option>
                  </select>
                  <Icon name="chevronDown" />
                </span>
              </template>
            </FormField>
            <ScopeFields v-if="system" ref="scopeFields" :key="`${kind}-${provider}`" v-model="scope" :kind="kind" :provider="provider" :system="system.name" :errors="errors.scope" @change="errors.scope = {}" />
          </template>
        </template>
        <div v-if="!context && (targets.view?.problems.length || targets.view?.left_out)" class="message" data-tone="warning" data-testid="target-file-problems">
          <Icon name="alert" />
          <div class="stack">
            <p v-for="p in targets.view.problems" :key="p.config">{{ t(`targets.file.${p.state}`, { file: p.config, tool: TOOL[p.tool] ?? p.tool }) }}</p>
            <p v-if="targets.view.left_out">{{ t('targets.file.leftOut', { n: targets.view.left_out }) }}</p>
          </div>
        </div>
      </ScrollArea>

      <div v-if="problem" class="message" data-tone="danger" role="alert" data-testid="target-link-problem">
        <Icon name="alert" />
        <div class="stack"><p>{{ problem }}</p><template v-if="login"><CopyCommand :command="login" testid="target-login-command" /><p>{{ t('targets.way.run') }}</p></template></div>
      </div>
      <div class="actions">
        <button type="button" class="btn" data-testid="target-link-cancel" @click="emit('cancel')">{{ t(nothing ? 'targets.link.close' : 'registry.dialog.cancel') }}</button>
        <ApproveButton v-if="!nothing" own :when="Boolean(question)" type="submit" class="btn btn-primary" :aria-disabled="busy || undefined" data-testid="target-link-ok">{{ busy && !chosen.record ? t('targets.link.running') : action }}</ApproveButton>
      </div>
    </form>
  </ModalDialog>
</template>
