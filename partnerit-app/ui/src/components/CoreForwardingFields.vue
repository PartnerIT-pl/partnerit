<script setup lang="ts">
// What an SSH link to a core forwards from this computer to the jumphost: X11 (off, untrusted `ssh -X`, trusted
// `ssh -Y`) and the SSH agent. Used by the registration of an SSH core (CoreRegister.vue) and by the dialog that
// changes a registered core's forwarding (CoreForwardingDialog.vue), so both say the same.
//
// Forms (forms/forms): the whole is a fieldset with its legend; X11 is a group of three radios (one choice of three)
// in a fieldset of its own, the SSH agent a single checkbox. Each hint is tied to its controls. Trusted X11 and the SSH
// agent each give the jumphost something of this computer, so choosing one shows its warning, in words and an icon,
// not in colour alone. Nothing is sent when a choice changes: the form's own button does that.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import Icon from './ui/Icon.vue'

export type X11Choice = 'off' | 'untrusted' | 'trusted'

/** `legend: false` hides the outer legend (a dialog whose title says it); `focus`: the X11 choice in force has the keyboard when the dialog opens. */
const props = defineProps<{ idBase: string; legend?: boolean; focus?: boolean }>()
const x11 = defineModel<X11Choice>('x11', { required: true })
const agent = defineModel<boolean>('agent', { required: true })
const { t } = useI18n()
const CHOICES: X11Choice[] = ['off', 'untrusted', 'trusted']
const ids = computed(() => ({
  x11Hint: `${props.idBase}-x11-hint`,
  x11Warning: `${props.idBase}-x11-warning`,
  agentHint: `${props.idBase}-agent-hint`,
}))
const x11Described = computed(() => (x11.value === 'trusted' ? `${ids.value.x11Hint} ${ids.value.x11Warning}` : ids.value.x11Hint))
</script>

<template>
  <fieldset class="setting-set core-forwarding" data-testid="core-forwarding-fields">
    <legend :class="legend === false ? 'visually-hidden' : undefined">{{ t('cores.register.ssh.forwarding') }}</legend>
    <fieldset class="core-x11" data-testid="core-x11" :data-value="x11">
      <legend class="core-x11-legend">{{ t('cores.x11.legend') }}</legend>
      <div class="core-x11-choices">
        <label v-for="c in CHOICES" :key="c" class="choice">
          <input v-model="x11" type="radio" :name="`${idBase}-x11`" :value="c" :autofocus="focus && c === x11" :aria-describedby="x11Described" data-testid="core-x11-choice" :data-value="c" />
          <span>{{ t(`cores.x11.${c}`) }}</span>
        </label>
      </div>
      <p :id="ids.x11Hint" class="field-hint">{{ t('cores.x11.hint') }}</p>
      <p v-if="x11 === 'trusted'" :id="ids.x11Warning" class="field-hint" data-tone="warning" data-testid="core-x11-warning">
        <Icon name="alert" />{{ t('cores.x11.trustedWarning') }}
      </p>
    </fieldset>
    <div class="setting-choice">
      <label class="choice">
        <input v-model="agent" type="checkbox" :aria-describedby="ids.agentHint" data-testid="core-forward-agent" />
        <span>{{ t('cores.register.ssh.agent') }}</span>
      </label>
      <p :id="ids.agentHint" class="field-hint" :data-tone="agent ? 'warning' : undefined">
        <Icon v-if="agent" name="alert" />{{ t('cores.register.ssh.agentHint') }}
      </p>
    </div>
  </fieldset>
</template>
