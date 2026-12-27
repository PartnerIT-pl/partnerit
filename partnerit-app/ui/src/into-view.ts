// A message that appears by itself in a view that can scroll: in a small window at a large text size it may start below the
// edge, or end there. It is brought in whole, by the shortest way, and the keyboard stays where it is.
import { nextTick } from 'vue'

export async function showWhole(message: () => HTMLElement | null | undefined): Promise<void> {
  await nextTick()
  message()?.scrollIntoView({ block: 'nearest' })
}
