<script setup lang="ts">
// "Add a PartnerIT core" as a dialog (ui-components/dialog): the registration of CoreRegister.vue, opened from the list
// of cores in the settings and from the screen of a failed link. Its first control has the keyboard; Escape and Cancel
// close it, except while a pairing runs (the code is already on its way, and its answer must reach the person), and while
// a computer is being checked: then they stop the check and the form stays.
// With `preset` it starts on the WSS step with the core's address typed: pairing a known core again after its
// certificate changed or its key was no longer accepted.
import { ref } from 'vue'
import type { CoresView } from '../api'
import CoreRegister from './CoreRegister.vue'
import ModalDialog from './ui/ModalDialog.vue'

defineProps<{
  activate?: boolean
  preset?: { name?: string; host?: string; port?: number; account?: string; behindProxy?: boolean; connectAtStart?: boolean }
}>()
const emit = defineEmits<{ close: []; done: [view: CoresView] }>()
const body = ref<HTMLElement | null>(null)
const register = ref<InstanceType<typeof CoreRegister> | null>(null)

const busy = () => Boolean(body.value?.querySelector('[aria-busy=true]'))

function cancel(): void {
  if (!register.value?.stopCheck() && !busy()) emit('close')
}
</script>

<template>
  <ModalDialog labelledby="core-add-title" @cancel="cancel" @dismissed="emit('close')">
    <div ref="body" class="modal-body core-add" data-testid="core-add-dialog">
      <CoreRegister
        ref="register"
        in-dialog
        title-id="core-add-title"
        :activate="activate"
        :start="preset ? 'wss' : 'choose'"
        :preset="preset"
        @cancel="emit('close')"
        @done="(v) => emit('done', v)"
      />
    </div>
  </ModalDialog>
</template>
