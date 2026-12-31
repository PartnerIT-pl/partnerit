<script setup lang="ts">
// A part of a page that opens under its heading (ui-components/accordion: each part needs a heading of its own, so the
// button stands in the heading and the content right after it). The whole line opens it; what the `meta` slot says is under
// the pointer too and holds no control of its own.
//
// The content is made when the part is opened for the first time, and stays. It opens by its row growing from nothing to its
// height (a transition of `grid-template-rows`, which can turn back half-way); a WebView that cannot do that opens it at once,
// and so does everybody who asked for less motion. While it is closed it is hidden, so neither the keyboard nor a screen
// reader enters it. The text is there from the first frame: nothing waits for the motion.
import { ref, watch } from 'vue'
import Icon from './Icon.vue'

const props = defineProps<{ title: string; open: boolean; id: string; testid?: string }>()
const emit = defineEmits<{ toggle: [] }>()
const seen = ref(props.open)
watch(
  () => props.open,
  (open) => {
    if (open) seen.value = true
  },
)
</script>

<template>
  <section class="fold" :data-open="open || undefined" :data-testid="testid">
    <div class="fold-head">
      <h5 class="fold-title">
        <button type="button" class="fold-button" :aria-expanded="open" :aria-controls="id" :data-testid="testid && `${testid}-toggle`" @click="emit('toggle')"><Icon name="chevronRight" />{{ title }}</button>
      </h5>
      <span v-if="$slots.meta" class="fold-meta"><slot name="meta" /></span>
    </div>
    <div :id="id" class="fold-body">
      <div class="fold-content">
        <div v-if="seen" class="fold-inner"><slot /></div>
      </div>
    </div>
  </section>
</template>
