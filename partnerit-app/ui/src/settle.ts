// A button that approves something waits for a moment (SETTLE_MS) after it appears, after what it approves changes, and
// after it comes under a pointer at rest, because the next question took the place of the one before: a click or a key
// meant for what stood there until now decides nothing. Refusing never waits. One rule for every such button
// (ui/ApproveButton.vue); its state is `aria-disabled` and a dashed border, without motion.
import { onBeforeUnmount, onMounted, ref, type Ref } from 'vue'
import { SETTLE_MS } from './question-rules'

const TICK = 100

const pointer = { x: -1, y: -1, movedAt: 0 }
function onPointer(e: PointerEvent): void {
  // An engine repeats the last position when the page changes under the pointer: that is no movement.
  if (e.clientX === pointer.x && e.clientY === pointer.y) return
  Object.assign(pointer, { x: e.clientX, y: e.clientY, movedAt: performance.now() })
}

interface Watched {
  el: () => HTMLElement | null
  at: { x: number; y: number } | null
  restart: () => void
  /** Out of view: it waits again when it comes back. */
  stop: () => void
}
const watched = new Set<Watched>()
let timer = 0

function look(): void {
  for (const w of watched) {
    const r = w.el()?.getBoundingClientRect()
    if (!r?.width) {
      if (w.at) w.stop()
      w.at = null
      continue
    }
    const moved = w.at && Math.abs(r.x - w.at.x) + Math.abs(r.y - w.at.y) > 2
    const under = pointer.x >= r.left && pointer.x <= r.right && pointer.y >= r.top && pointer.y <= r.bottom
    if (!w.at || (moved && under && performance.now() - pointer.movedAt > TICK)) w.restart()
    w.at = { x: r.x, y: r.y }
  }
}

function follow(w: Watched): void {
  if (!watched.size) {
    window.addEventListener('pointermove', onPointer, { capture: true, passive: true })
    window.addEventListener('pointerdown', onPointer, { capture: true, passive: true })
    timer = window.setInterval(look, TICK)
  }
  watched.add(w)
  look()
}
function unfollow(w: Watched): void {
  watched.delete(w)
  if (watched.size) return
  window.removeEventListener('pointermove', onPointer, { capture: true })
  window.removeEventListener('pointerdown', onPointer, { capture: true })
  window.clearInterval(timer)
}

/** `ready` once the button has stood still in view for the moment; `restart` when what it approves is another thing. */
export function useSettled(el: Ref<HTMLElement | null>): { ready: Ref<boolean>; settled: () => boolean; restart: () => void } {
  const ready = ref(false)
  let waiting = 0
  function stop(): void {
    ready.value = false
    window.clearTimeout(waiting)
  }
  function restart(): void {
    stop()
    waiting = window.setTimeout(() => (ready.value = true), SETTLE_MS)
  }
  const w: Watched = { el: () => el.value, at: null, restart, stop }
  onMounted(() => {
    restart()
    follow(w)
  })
  onBeforeUnmount(() => {
    window.clearTimeout(waiting)
    unfollow(w)
  })
  return {
    ready,
    /** Asked at the press: the button may have moved since the last look. */
    settled: () => {
      look()
      return ready.value
    },
    restart,
  }
}
