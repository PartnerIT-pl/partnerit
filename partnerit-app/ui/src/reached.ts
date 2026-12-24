// A part of a dialog that must have been in view before the dialog's button acts: the values a person confirms by
// connecting (ConnectDialog.vue). In an ordinary window the whole of it is in view at once and nothing changes. In a small
// window or at a large text size it can be below the docked row of actions: the button then first brings it into view, a
// part at a time, and confirms only once every item has been seen. What was seen counts until the items change.
import { computed, onBeforeUnmount, onMounted, reactive, watch, type ComputedRef, type Ref } from 'vue'

export function useReached(part: Ref<HTMLElement | null>, key: () => string): { reached: ComputedRef<boolean>; bring: () => void } {
  const seen = reactive({ items: new Set<number>(), of: 0 })
  let frame = 0
  let sizes: ResizeObserver | null = null

  const items = () => [...(part.value?.querySelectorAll<HTMLElement>('li') ?? [])]
  const bodyOf = () => part.value?.closest<HTMLElement>('.modal-body') ?? null

  /** The edges of what is not covered: under a docked heading, above the docked row of actions. */
  function view(body: HTMLElement): { top: number; bottom: number } {
    const box = body.getBoundingClientRect()
    let { top, bottom } = box
    const docked = (e: Element | null) => (e && getComputedStyle(e).position === 'sticky' ? e.getBoundingClientRect() : null)
    top = Math.max(top, docked(body.querySelector(':scope > .modal-head'))?.bottom ?? top)
    bottom = Math.min(bottom, docked(body.querySelector(':scope > .actions'))?.top ?? bottom)
    return { top, bottom }
  }

  function look(): void {
    frame = 0
    const body = bodyOf()
    const all = items()
    seen.of = all.length
    if (!body || !body.getClientRects().length || getComputedStyle(body).visibility === 'hidden') return
    const v = view(body)
    for (const [i, li] of all.entries()) {
      const r = li.getBoundingClientRect()
      // An item taller than the view counts once its end has been in view, which passes its start.
      if (r.bottom <= v.bottom + 1 && (r.top >= v.top - 1 || r.height > v.bottom - v.top)) seen.items.add(i)
    }
  }
  const soon = () => {
    frame ||= requestAnimationFrame(look)
  }

  watch(
    key,
    () => {
      seen.items.clear()
      seen.of = 0
      soon()
    },
    { flush: 'post' },
  )
  watch(part, soon, { flush: 'post' })
  onMounted(() => {
    document.addEventListener('scroll', soon, { capture: true, passive: true })
    window.addEventListener('resize', soon)
    if (typeof ResizeObserver === 'function' && bodyOf()) {
      sizes = new ResizeObserver(soon)
      sizes.observe(bodyOf()!)
    }
    soon()
  })
  onBeforeUnmount(() => {
    cancelAnimationFrame(frame)
    sizes?.disconnect()
    document.removeEventListener('scroll', soon, { capture: true })
    window.removeEventListener('resize', soon)
  })

  return {
    reached: computed(() => seen.of > 0 && seen.items.size >= seen.of),
    /** Brings the next part into view; the keyboard stays on the button. */
    bring: () => {
      const body = bodyOf()
      const next = items().find((_, i) => !seen.items.has(i))
      if (!body || !next || !part.value) return
      const v = view(body)
      const gap = 8
      const whole = part.value.getBoundingClientRect()
      const r = next.getBoundingClientRect()
      // The whole note at the end of the view when it fits there, so what stands above it stays as well; else from its
      // start, and then from the next value, or on by not quite a view within a long one.
      if (whole.height + 2 * gap <= v.bottom - v.top) body.scrollTop += whole.bottom + gap - v.bottom
      else if (whole.top > v.top + gap + 1) body.scrollTop += whole.top - v.top - gap
      else {
        const on = Math.min(r.top - v.top - gap, whole.bottom + gap - v.bottom)
        body.scrollTop += on > 1 ? on : (v.bottom - v.top) * 0.8
      }
      soon()
    },
  }
}
