// Whether the window is short, as in the styles (40em: a small window, or an ordinary one at a large text size): a dialog that
// an ordinary window shows as a page with its button then shows a part of it, and the button brings the rest into view first.
import { onBeforeUnmount, ref, type Ref } from 'vue'

export function useShortWindow(): Ref<boolean> {
  const query = window.matchMedia('(max-height: 40em)')
  const short = ref(query.matches)
  const change = () => (short.value = query.matches)
  query.addEventListener('change', change)
  onBeforeUnmount(() => query.removeEventListener('change', change))
  return short
}
