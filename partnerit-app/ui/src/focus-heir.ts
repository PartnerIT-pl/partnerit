// The keyboard stays where a button was replaced by the next one (job-3kbw): "Check for updates" turns into "Update to
// <version>", and a removed button would drop the focus to the page. While the focus is on something in `root` that the change
// of `source` removes, it goes to the first `selector` in `root`. Focus that the person moved elsewhere is left alone.
import { nextTick, watch, type Ref, type WatchSource } from 'vue'

export function focusHeir(root: Ref<HTMLElement | null>, source: WatchSource, selector: string): void {
  watch(source, async () => {
    const before = document.activeElement
    if (!before || !root.value?.contains(before)) return
    await nextTick()
    if (!before.isConnected && (!document.activeElement || document.activeElement === document.body)) root.value?.querySelector<HTMLElement>(selector)?.focus()
  })
}
