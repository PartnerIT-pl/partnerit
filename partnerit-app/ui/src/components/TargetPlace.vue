<script setup lang="ts">
// A cluster or an account in one more system, or the part of it that belongs to a system it is in (job-iwj4.6). A host goes
// into a system as a whole (HostSystemDialog.vue); these always with a scope, and "the whole cluster" is a choice of its
// own (ScopeFields.vue). Nothing is contacted.
import { computed, nextTick, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { asApiError } from '../api'
import { kb } from '../kb'
import type { SystemHead } from '../kb-api'
import { kbErrorText } from '../kb-text'
import { emptyScope, placementIn, placeTarget, readScope, refusedField, scopeDraft, scopeWord, setTargetScope, type ScopeErrors } from '../targets'
import type { PlacementView, TargetRow } from '../targets-api'
import ScopeFields from './ScopeFields.vue'
import FormField from './ui/FormField.vue'
import { systemOption } from '../system-place'
import Icon from './ui/Icon.vue'
import ModalDialog from './ui/ModalDialog.vue'

const props = defineProps<{ target: TargetRow; /** Null: the record is put in a system it is not in. */ placement: PlacementView | null }>()
const emit = defineEmits<{ cancel: []; saved: [row: TargetRow, system: Pick<SystemHead, 'id' | 'name'>, added: boolean] }>()
const { t, te } = useI18n()
const form = ref<HTMLFormElement | null>(null)
const free = computed(() => kb.systems.filter((s) => !placementIn(props.target, s.id)))
const systemId = ref(free.value.length === 1 ? free.value[0]!.id : '')
const system = computed(() => props.placement?.system ?? free.value.find((s) => s.id === systemId.value) ?? null)
const scope = ref(props.placement ? scopeDraft(props.placement) : emptyScope())
const errors = ref<ScopeErrors>({})
const systemError = ref<string | null>(null)
const problem = ref<string | null>(null)
const busy = ref(false)
const fields = ref<InstanceType<typeof ScopeFields> | null>(null)

async function save(): Promise<void> {
  if (busy.value) return
  problem.value = null
  systemError.value = system.value ? null : t('targets.place.systemNeeded')
  fields.value?.commit()
  const said = system.value ? readScope(t, props.target.kind, scope.value, props.target.provider) : null
  errors.value = said?.errors ?? {}
  if (!system.value || !said?.scope) {
    await nextTick()
    form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
    return
  }
  busy.value = true
  const to = { id: system.value.id, name: system.value.name }
  try {
    const row = props.placement ? await setTargetScope(props.target.record_id, to.id, said.scope) : await placeTarget(props.target.record_id, to.id, said.scope)
    emit('saved', row, to, !props.placement)
  } catch (e) {
    // A refusal about one field stands under it, as the form's own errors do; any other one under the form.
    const error = asApiError(e)
    const field = refusedField(error)
    if (field) errors.value = { [field]: kbErrorText(t, te, error) }
    else problem.value = kbErrorText(t, te, error)
    busy.value = false
    if (field) {
      await nextTick()
      form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
    }
  }
}
</script>

<template>
  <ModalDialog labelledby="target-place-title" @cancel="emit('cancel')" @dismissed="emit('cancel')">
    <form ref="form" class="modal-body target-place" novalidate data-testid="target-place-dialog" :data-edit="Boolean(placement) || undefined" @submit.prevent="save()">
      <div class="modal-head">
        <Icon :name="target.kind === 'cluster' ? 'cluster' : 'cloud'" />
        <h2 id="target-place-title">{{ placement ? t('targets.place.changeTitle', { name: target.label, system: placement.system.name }) : t('targets.place.title', { name: target.label }) }}</h2>
      </div>
      <p v-if="!placement && !free.length" data-testid="target-place-nowhere">{{ t(kb.systems.length ? 'targets.place.everywhere' : 'targets.place.noSystems') }}</p>
      <template v-else>
        <p v-if="placement">{{ t(`targets.place.changeLead${scopeWord(target.kind, target.provider)}`, { system: placement.system.name }) }}</p>
        <FormField v-if="!placement" id="target-place-system" :label="t('registry.dialog.field.system')" :error="systemError" error-testid="target-place-system-error">
          <template #default="{ describedby, invalid }">
            <span class="select-wrap">
              <select id="target-place-system" v-model="systemId" class="input" name="system" autofocus :aria-describedby="describedby" :aria-invalid="invalid" data-testid="target-place-system" @change="systemError = null">
                <option value="" disabled>{{ t('targets.place.choose') }}</option>
                <option v-for="s in free" :key="s.id" :value="s.id">{{ systemOption(t, s) }}</option>
              </select>
              <Icon name="chevronDown" />
            </span>
          </template>
        </FormField>
        <ScopeFields v-if="system" ref="fields" v-model="scope" :kind="target.kind" :provider="target.provider" :system="system.name" :errors="errors" @change="errors = {}" />
      </template>
      <p v-if="problem" class="message" data-tone="danger" role="alert" data-testid="target-place-problem"><Icon name="alert" /><span>{{ problem }}</span></p>
      <div class="actions">
        <button type="button" class="btn" data-testid="target-place-cancel" @click="emit('cancel')">{{ t('registry.dialog.cancel') }}</button>
        <button v-if="placement || free.length" type="submit" class="btn btn-primary" :aria-disabled="busy || undefined" data-testid="target-place-ok">{{ placement ? t('targets.place.save') : system ? t('targets.place.ok', { system: system.name }) : t('targets.place.okAny') }}</button>
      </div>
    </form>
  </ModalDialog>
</template>
