// What the page knows about the link to the core in use, beside its state in `app.state.core` (src-tauri/src/core_link.rs):
//
// - `link_quality`, the core's measure of the link every 2 s (round trip, frames and kbit a second of the desktop
//   views), shown at the foot of the desktop views; it is forgotten when the link is not up, so a stale value is never
//   shown;
// - `core-refused-steps`, the steps the core refused while no window was attached, sent at every link when there are
//   any: kept until the person has seen them (CoreLinkBand.vue), then the core's list is emptied
//   (`core_refused_steps_clear`), so the next link does not bring them again;
// - `core-events-missed`, sent when the page missed events of the core (the link was down, or a new window session
//   began): the lists the events keep are read again, and `missed` counts up so the workspace can say so once;
// - when a broken link is being linked again (`failed` with `reconnect`), when that state arrived, for the countdown.
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import { coresApi, type CoreLinkState, type LinkQuality, type Reconnect, type RefusedStep } from './api'
import { kb, reloadKb } from './kb'
import { reloadServices } from './services'
import { app } from './state'

export const link = reactive({
  quality: null as LinkQuality | null,
  refused: [] as RefusedStep[],
  /** Grows by one every time the page missed events and read its lists again. */
  missed: 0,
  /** When the current `reconnect` state arrived (ms since the epoch); 0 while none. */
  pauseFrom: 0,
})

/** The try of a broken link being linked again, or null when the link is not being linked again. */
export function reconnecting(s: CoreLinkState | undefined | null): Reconnect | null {
  return s?.state === 'failed' && s.reconnect ? s.reconnect : null
}

/** Whether the link is down while the workspace stays: terminals and views keep their last picture. */
export const linkDown = (): boolean => reconnecting(app.state?.core) !== null

/** Subscribes to the link's events of the page. */
export async function initLink(): Promise<void> {
  await listen<LinkQuality>('link_quality', (e) => {
    if (app.state?.core?.state === 'linked') link.quality = e.payload
  })
  await listen<{ steps?: RefusedStep[] }>('core-refused-steps', (e) => {
    // The core sends its whole list, oldest first.
    link.refused = Array.isArray(e.payload?.steps) ? e.payload.steps : []
  })
  await listen<{ seq: number | null }>('core-events-missed', () => {
    link.missed++
    void reloadServices()
    if (kb.open) void reloadKb()
  })
  watch(
    () => app.state?.core,
    (s, before) => {
      if (s?.state !== 'linked') link.quality = null
      const r = reconnecting(s)
      const was = reconnecting(before)
      if (!r) link.pauseFrom = 0
      else if (!was || was.attempt !== r.attempt) link.pauseFrom = Date.now()
    },
    { immediate: true },
  )
}

/** The person has seen the refused steps: they leave the page and the core's list. A failure keeps them in the core. */
export async function dismissRefused(): Promise<void> {
  link.refused = []
  try {
    await coresApi.refusedStepsClear()
  } catch {
    // The link is down or the core refused: they come again at the next link, which is better than losing them.
  }
}
