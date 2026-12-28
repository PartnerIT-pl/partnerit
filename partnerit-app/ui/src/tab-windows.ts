// Tabs in windows of their own (src-tauri/src/tab_windows.rs, job-h17y): the order of the steps of a move for the page,
// without anything that is drawn. A window (the main one and a tab window alike) gives `followTabs` two acts, building a tab
// and letting one go, and this module calls them when the window process says so. The window process decides which window
// owns a tab; the page never does.
//
// A tab window's page starts like the main window's: `followTabs` first listens and then asks for the state, so a tab that
// comes meanwhile is not missed; what it owns is built (a reload of the page), what is offered to it is taken.
//
// The keyboard and the pointer of a drag: the tab keeps the pointer (`setPointerCapture`), so its own window hears the move
// and the release wherever they happen, on X11, Wayland and Windows. While the button is down no other window hears the
// pointer; once it is up, the one under it does, and says so (`hearDrags`). HTML drag and drop is not used: on Windows the
// window's file drops (WebPromptDialog.vue) take its place, and nowhere does it tell a release on the desktop from Escape.
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import { reactive } from 'vue'
import { asApiError, tabWindowsApi, TAB_DRAG_EVENT, TAB_GONE_EVENT, TAB_OFFER_ENDED_EVENT, TAB_OFFER_EVENT, TAB_PLACE_EVENT, type PlacedTab, type TabOfferEnded, type TabPlaceChange } from './api'
import { asker, tabAbout, type About } from './tab-window-rules'
import { windowLabel } from './window-kind'

export const tabWindows = reactive({
  /** This window's label, once known. */
  window: null as string | null,
  /** Every tab the window process knows, with the window it is in. */
  tabs: [] as PlacedTab[],
})

export interface TabHost {
  /** This window owns the tab: build it (at `index` of the strip, else at the end) and open its terminal or view. A page that
   *  has the tab already does nothing. `returned`: its window was closed, nobody sent it here. */
  take: (placed: PlacedTab, index: number | null, returned?: boolean) => void
  /** Another window owns the tab: drop it here without closing anything in the core (`TerminalSession.detach`). */
  leave: (placed: PlacedTab) => void
  /** A tab of this window was offered and stays here. */
  stays?: (ended: TabOfferEnded) => void
}

function remember(p: PlacedTab): boolean {
  const at = tabWindows.tabs.findIndex((x) => x.id === p.id)
  // Events and answers may cross: the change with the higher number is the later one.
  if (at >= 0 && tabWindows.tabs[at].generation > p.generation) return false
  if (at >= 0) tabWindows.tabs.splice(at, 1, p)
  else tabWindows.tabs.push(p)
  return true
}

/** The tabs of `learnTabs`, until `followTabs` has the newer list. */
let learnt: string[] = []
/** Reads which tab is in which window, before the page has questions to ask (question-owner.ts); it builds no tab yet. */
export async function learnTabs(): Promise<void> {
  const { tabs } = await tabWindowsApi.state()
  learnt = tabs.map((p) => p.id)
  tabs.forEach(remember)
}

/** Follows the tabs of this window for its lifetime; the answer stops it. */
export async function followTabs(host: TabHost): Promise<UnlistenFn> {
  const offs: UnlistenFn[] = []
  let label: string | null = null
  const taken = new Set<number>()
  async function take(p: PlacedTab): Promise<void> {
    const { offer } = p
    if (!offer || offer.to !== label || taken.has(offer.offer)) return
    taken.add(offer.offer)
    try {
      const mine = await tabWindowsApi.accept(p.id, offer.offer)
      remember(mine)
      host.take(mine, offer.index)
    } catch (e) {
      // Too late, or taken back: the tab is where it was. Another failure is told, so the offer does not wait for its end.
      const { code } = asApiError(e)
      if (code !== 'tab_offer_gone') await tabWindowsApi.refuse(p.id, offer.offer, code).catch(() => {})
    }
  }
  offs.push(
    await listen<PlacedTab>(TAB_OFFER_EVENT, (e) => {
      remember(e.payload)
      void take(e.payload)
    }),
    await listen<TabPlaceChange>(TAB_PLACE_EVENT, (e) => {
      const { from, why, index, ...placed } = e.payload
      if (!remember(placed)) return
      if (from === label) host.leave(placed)
      // A tab this window took is built after its own `accept` answered; one it was given back is built here.
      else if (placed.window === label && why === 'window_closed') host.take(placed, index, true)
    }),
    await listen<TabOfferEnded>(TAB_OFFER_ENDED_EVENT, (e) => {
      const known = tabWindows.tabs.find((x) => x.id === e.payload.id)
      if (known?.offer?.offer === e.payload.offer) known.offer = null
      if (e.payload.window === label && e.payload.why !== 'replaced') host.stays?.(e.payload)
    }),
    await listen<{ id: string }>(TAB_GONE_EVENT, (e) => {
      const at = tabWindows.tabs.findIndex((x) => x.id === e.payload.id)
      if (at >= 0) tabWindows.tabs.splice(at, 1)
    }),
  )
  const state = await tabWindowsApi.state()
  label = tabWindows.window = state.window
  // Closed since they were learnt, when nobody listened yet.
  for (const id of learnt.splice(0)) {
    const at = tabWindows.tabs.findIndex((x) => x.id === id)
    if (at >= 0 && !state.tabs.some((p) => p.id === id)) tabWindows.tabs.splice(at, 1)
  }
  for (const p of state.tabs) {
    // An offer that was heard while the answer was on its way is the newer one.
    const heard = tabWindows.tabs.find((x) => x.id === p.id)?.offer
    remember(heard && heard.offer > (p.offer?.offer ?? 0) ? { ...p, offer: heard } : p)
  }
  // What was heard and what was answered, together: an event before the label was known did nothing yet.
  for (const p of [...tabWindows.tabs]) {
    if (p.window === label) host.take(p, null)
    else void take(p)
  }
  return () => offs.splice(0).forEach((off) => off())
}

/** The tab was closed or ended: this page forgets it with the window process. */
export function forgetTab(id: string, undelivered = false): Promise<void> {
  const at = tabWindows.tabs.findIndex((x) => x.id === id)
  if (at >= 0) tabWindows.tabs.splice(at, 1)
  return tabWindowsApi.closed(id, undelivered)
}

/** The known tab of a terminal or a desktop session, wherever it is. */
export const placedTab = (core: string | null, what: { terminal: string } | { kind: 'rdp' | 'vnc' | 'web'; session: string }): PlacedTab | undefined =>
  tabWindows.tabs.find((p) => p.tab.core === core && ('terminal' in what ? p.tab.terminal === what.terminal : p.tab.kind === what.kind && p.tab.session === what.session))

/** Whether this window is the one that tells what happens to a session or an agent: the one that has its tab, else the main one. */
export const tellsOf = (core: string | null | undefined, kind: About['kind'], session: string): boolean => asker(tabAbout(tabWindows.tabs, { kind, core: core ?? null, session })) === windowLabel()

/**
 * Tells the window process when the pointer is over this window right after a tab of another window was released. `at`
 * says whether a point is on the strip, and before which tab.
 */
export function hearDrags(at: (x: number, y: number) => { strip: boolean; index: number | null }): Promise<UnlistenFn> {
  let dragged = false
  const hear = (e: PointerEvent) => {
    if (!dragged || e.buttons !== 0) return
    dragged = false
    const { strip, index } = at(e.clientX, e.clientY)
    void tabWindowsApi.dragHere(strip, index).catch(() => {})
  }
  for (const type of ['pointerover', 'pointermove'] as const) window.addEventListener(type, hear, true)
  return listen<{ from: string; active: boolean }>(TAB_DRAG_EVENT, (e) => {
    dragged = e.payload.active && e.payload.from !== tabWindows.window
  }).then((off) => () => {
    off()
    for (const type of ['pointerover', 'pointermove'] as const) window.removeEventListener(type, hear, true)
  })
}
