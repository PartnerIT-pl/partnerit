// What the page knows about the links to the cores, beside the active core's state in `app.state.core` and every core's
// on its row of the list of cores (src-tauri/src/core_link.rs, links.rs):
//
// - `link_quality`, the active core's measure of its link every 2 s (round trip, frames and kbit a second of the desktop
//   views), shown at the foot of the desktop views; it is forgotten when the link is not up, so a stale value is never
//   shown;
// - `core-refused-steps`, the steps a core refused while no window was attached, sent at every link when there are
//   any: kept with their core until the person has seen them (CoreLinkBand.vue), then each core's list is emptied
//   (`core_refused_steps_clear`), so the next link does not bring them again;
// - `core-events-missed`, sent when the page missed events of a core (the link was down, or a new window session
//   began): the lists the events keep are read again (the active core's all, another core's questions), and `missed`
//   counts up so the workspace can say so once;
// - `core-x11-notice`, sent when a core's SSH link asked for X11 forwarding and no display arrived: kept with its core
//   until the person has seen it (CoreLinkBand.vue), and replaced by the next one of the same core;
// - when a broken link is being linked again (`failed` with `reconnect`), when that state arrived, for the countdown.
import { computed, onBeforeUnmount, reactive, ref, watch, type ComputedRef } from 'vue'
import { coresApi, listenCore, listenShown, shownCore, type CoreLinkState, type CoreX11Notice, type LinkQuality, type Reconnect, type RefusedStep } from './api'
import { reloadCoreQuestions } from './cores'
import { reloadMerges } from './host-merge-follow'
import { kb, reloadKb } from './kb'
import { reloadObserved } from './registry'
import { reloadQueues, reloadServices } from './services'
import { app } from './state'

export const link = reactive({
  quality: null as LinkQuality | null,
  refused: [] as RefusedStep[],
  /** The X11 notices not seen yet, one per core. */
  x11: [] as (CoreX11Notice & { core: string })[],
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

/**
 * The countdown to the next try of the active core's link while it is being linked again, for a component: `retry` is
 * the try (null while the link is not being linked again) and `nextTry` its sentence (`coreLink.down.next` or
 * `.now`), which changes every second. Nothing here is announced: the components announce the start themselves.
 */
export function useNextTry(t: (key: string, named?: Record<string, unknown>) => string): { retry: ComputedRef<Reconnect | null>; nextTry: ComputedRef<string> } {
  const retry = computed(() => reconnecting(app.state?.core))
  const now = ref(Date.now())
  let timer = 0
  watch(
    retry,
    (r) => {
      window.clearInterval(timer)
      timer = 0
      if (r) {
        now.value = Date.now()
        timer = window.setInterval(() => (now.value = Date.now()), 1000)
      }
    },
    { immediate: true },
  )
  onBeforeUnmount(() => window.clearInterval(timer))
  const left = computed(() => (retry.value ? Math.max(0, retry.value.retry_in_s - Math.floor((now.value - link.pauseFrom) / 1000)) : 0))
  const nextTry = computed(() =>
    !retry.value ? '' : left.value > 0 ? t('coreLink.down.next', { n: left.value, attempt: retry.value.attempt }) : t('coreLink.down.now', { attempt: retry.value.attempt }),
  )
  return { retry, nextTry }
}

/** Subscribes to the link's events of the page. */
export async function initLink(): Promise<void> {
  await listenShown<LinkQuality>('link_quality', (quality) => {
    if (app.state?.core?.state === 'linked') link.quality = quality
  })
  await listenCore<{ steps?: RefusedStep[] }>('core-refused-steps', (payload, core) => {
    // The core sends its whole list, oldest first; it replaces what the page kept of that core.
    const steps = Array.isArray(payload?.steps) ? payload.steps : []
    link.refused = [...link.refused.filter((s) => s.core !== core), ...steps.map((s) => ({ ...s, core }))]
  })
  await listenCore<CoreX11Notice>('core-x11-notice', (payload, core) => {
    if (payload?.kind !== 'no_display') return
    link.x11 = [...link.x11.filter((n) => n.core !== core), { kind: payload.kind, trust: payload.trust === 'trusted' ? 'trusted' : 'untrusted', core }]
  })
  await listenCore<{ seq: number | null }>('core-events-missed', (_payload, core) => {
    link.missed++
    void reloadCoreQuestions(core)
    if (core !== shownCore()) {
      void reloadQueues(core)
      return
    }
    void reloadServices()
    // The merges first: the page of an absorbed host goes on with the kept one, before the lists come without it.
    void reloadMerges().then(() => {
      void reloadObserved()
      if (kb.open) void reloadKb()
    })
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

/** The person has seen the refused steps: they leave the page and their cores' lists. A failure keeps them in the core. */
export async function dismissRefused(): Promise<void> {
  const cores = [...new Set(link.refused.map((s) => s.core))]
  link.refused = []
  for (const core of cores) {
    try {
      await coresApi.refusedStepsClear(core)
    } catch {
      // The link is down or the core refused: they come again at the next link, which is better than losing them.
    }
  }
}

/** The person has seen the X11 notice of `core`. */
export function dismissX11(core: string): void {
  link.x11 = link.x11.filter((n) => n.core !== core)
}
