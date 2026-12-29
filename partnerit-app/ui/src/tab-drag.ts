// Dragging a tab with the mouse or a pen (job-h17y). Everything it does is also in the tab's menu (TabMenu.vue), and on Wayland,
// where a window does not know its place on the screen, the menu is the sure way.
//   - along the strip: the tab stands where a line shows;
//   - over the work area: beside the tab that is shown, in the half that is marked;
//   - out of the window: into a new window, or into the window of tabs it is released on (src-tauri/src/tab_windows.rs says which);
//   - Escape: nothing.
//
// The strip keeps the pointer (`setPointerCapture`), so this window hears the move and the release wherever they happen. HTML
// drag and drop is not used (tab-windows.ts says why). A finger scrolls the strip and does not drag.
import { listen } from '@tauri-apps/api/event'
import { onBeforeUnmount, onMounted, reactive, type Ref } from 'vue'
import { tabWindowsApi, TAB_DRAG_EVENT, type TabDropped } from './api'
import { fits, inPair, partnerIn, type Direction } from './split'
import { moveTab, whyStuck } from './tab-moves'
import { reordered } from './tab-window-rules'
import { hearDrags } from './tab-windows'
import { isTabWindow, windowLabel } from './window-kind'
import { allTabs, canPair, companion, isViewTab, paneTab, putTab, showPair, split, twoShown, widthsOf, workspace, type StripTab } from './workspace'

/** How far the pointer moves before a press on a tab is a drag, in pixels. */
const FAR = 6

export type DropPlace =
  | { on: 'strip'; index: number; line: { x: number; y: number; height: number } }
  | { on: 'half'; first: number; second: number; other: number; box: { x: number; y: number; width: number; height: number } }
  /** Outside this window; `stuck`: the tab cannot go there now. */
  | { on: 'outside'; stuck: 'starting' | 'ended' | 'view' | null }

export const tabDrag = reactive({
  /** The tab that is being dragged in this window. */
  key: null as number | null,
  x: 0,
  y: 0,
  over: null as DropPlace | null,
  /** A tab of another window is being dragged: this window's strip is a place to drop it. */
  coming: false,
})

export function useTabDrag(tablist: Ref<HTMLElement | null>, deck: Ref<HTMLElement | null>): void {
  let press: { key: number; x: number; y: number; pointer: number } | null = null
  /** The window process was told of the drag. */
  let told = false

  const boxes = () => [...(tablist.value?.querySelectorAll<HTMLElement>('.tab') ?? [])].map((el) => el.getBoundingClientRect())
  /** The place on the strip under a point: before which tab, or null when the point is not on the strip. The button before the first tab
   *  counts as the strip's beginning, and the list of all tabs as its end. */
  function onStrip(x: number, y: number): number | null {
    const box = tablist.value?.parentElement?.getBoundingClientRect()
    if (!box || x < box.left || x > box.right || y < box.top || y > box.bottom) return null
    const at = boxes().findIndex((b) => x < b.left + b.width / 2)
    return at < 0 ? boxes().length : at
  }
  const stuckOf = (tab: StripTab): 'starting' | 'ended' | 'view' | null => {
    if (isViewTab(tab)) return 'view'
    const why = whyStuck(tab)
    return why === 'display' ? 'view' : why
  }

  function half(tab: StripTab, x: number, y: number): DropPlace | null {
    const box = deck.value?.getBoundingClientRect()
    // A tab that is always alone goes beside none, and none beside it.
    const alone = [tab, allTabs().find((t) => t.key === workspace.activeKey)].some((t) => t && !canPair(t))
    if (!box || alone || x < box.left || x > box.right || y < box.top || y > box.bottom) return null
    const pair = twoShown() ? split.pair : null
    const shown = paneTab()
    const place = (layout: Direction) => {
      const start = layout === 'columns' ? x < box.left + box.width / 2 : y < box.top + box.height / 2
      const other = pair ? (inPair(pair, tab.key) ? partnerIn(pair, tab.key) : start ? pair.second : pair.first) : ((shown?.key === tab.key ? companion() : shown)?.key ?? null)
      if (other === null) return null
      const [first, second] = start ? [tab.key, other] : [other, tab.key]
      // Which of the two is beside it depends on the half, and what fits on the two.
      return split.room && !fits(layout, split.room, widthsOf({ first, second })) ? null : { layout, start, other, first, second }
    }
    const found = place(split.direction) ?? place(split.direction === 'columns' ? 'rows' : 'columns')
    if (!found) return null
    const { layout, start, other, first, second } = found
    // As it is already.
    if (pair && pair.first === first && pair.second === second) return null
    const part = layout === 'columns' ? { width: box.width / 2, height: box.height } : { width: box.width, height: box.height / 2 }
    return { on: 'half', first, second, other, box: { x: start || layout === 'rows' ? box.left : box.left + part.width, y: start || layout === 'columns' ? box.top : box.top + part.height, ...part } }
  }

  function placeAt(tab: StripTab, x: number, y: number): DropPlace | null {
    if (x < 0 || y < 0 || x >= window.innerWidth || y >= window.innerHeight) return { on: 'outside', stuck: stuckOf(tab) }
    const index = onStrip(x, y)
    if (index === null) return half(tab, x, y)
    const order = allTabs().map((t) => t.key)
    const keys = inPair(split.pair, tab.key) ? [split.pair!.first, split.pair!.second] : [tab.key]
    if (reordered(order, keys, index).join() === order.join()) return null
    const all = boxes()
    const strip = tablist.value!.getBoundingClientRect()
    const edge = index < all.length ? all[index].left : all[all.length - 1].right
    return { on: 'strip', index, line: { x: Math.min(strip.right, Math.max(strip.left + 2, edge)), y: strip.top, height: strip.height } }
  }

  const dragged = () => allTabs().find((t) => t.key === tabDrag.key)

  function move(e: PointerEvent): void {
    if (!press || e.pointerId !== press.pointer) return
    if (tabDrag.key === null) {
      if (Math.hypot(e.clientX - press.x, e.clientY - press.y) < FAR) return
      const tab = allTabs().find((t) => t.key === press!.key)
      if (!tab) return end()
      tablist.value?.setPointerCapture(press.pointer)
      tabDrag.key = tab.key
      document.documentElement.dataset.tabDrag = 'true'
      told = stuckOf(tab) === null
      if (told) void tabWindowsApi.drag(true).catch(() => {})
    }
    e.preventDefault()
    const tab = dragged()
    if (!tab) return cancel()
    Object.assign(tabDrag, { x: e.clientX, y: e.clientY, over: placeAt(tab, e.clientX, e.clientY) })
  }

  /** Forgets the drag in this window. */
  function end(): void {
    const { pointer } = press ?? {}
    press = null
    if (pointer !== undefined && tablist.value?.hasPointerCapture(pointer)) tablist.value.releasePointerCapture(pointer)
    tabDrag.key = null
    tabDrag.over = null
    delete document.documentElement.dataset.tabDrag
  }
  function cancel(): void {
    if (told) void tabWindowsApi.drag(false).catch(() => {})
    told = false
    end()
  }

  async function up(e: PointerEvent): Promise<void> {
    if (!press || e.pointerId !== press.pointer) return
    const tab = dragged()
    // A click, or the tab went while it was dragged: the other windows are to forget the drag.
    if (!tab) return cancel()
    const over = placeAt(tab, e.clientX, e.clientY)
    const index = onStrip(e.clientX, e.clientY)
    // The release is no click on the tab.
    window.addEventListener('click', swallow, { capture: true, once: true })
    setTimeout(() => window.removeEventListener('click', swallow, true))
    if (index !== null || !told) {
      cancel()
      if (over?.on === 'strip') putTab(tab.key, over.index)
      else if (over?.on === 'half') showPair(over.first, over.second, tab.key)
      return
    }
    end()
    told = false
    // Another window may lie over this one: the window process knows where the button came up.
    const to = await tabWindowsApi.drop(over?.on === 'outside').catch((): TabDropped => ({ to: null, strip: false, index: null }))
    if (to.to && to.to !== windowLabel()) {
      // The only tab of a window has a window of its own already.
      if (to.to === 'new' && isTabWindow() && allTabs().length === 1) return
      await moveTab(tab.key, to.to, { index: to.strip ? to.index : null, at: 'pointer' })
    } else if (over?.on === 'half') showPair(over.first, over.second, tab.key)
  }
  const swallow = (e: Event) => (e.preventDefault(), e.stopPropagation())

  function down(e: PointerEvent): void {
    const target = e.target as HTMLElement
    const key = Number(target.closest('.tab')?.querySelector<HTMLElement>('[role=tab]')?.dataset.key)
    if (e.button !== 0 || e.pointerType === 'touch' || !key || target.closest('.tab-close')) return
    press = { key, x: e.clientX, y: e.clientY, pointer: e.pointerId }
  }
  /** A press does not take the keyboard from the terminal: a click gives it to the tab's own (it selects the tab), and a drag
   *  leaves it, and the shown tab, as they are. */
  function pressed(e: MouseEvent): void {
    if (e.button === 0 && (e.target as HTMLElement).closest('[role=tab]')) e.preventDefault()
  }
  function escape(e: KeyboardEvent): void {
    if (tabDrag.key === null || e.key !== 'Escape') return
    e.preventDefault()
    e.stopImmediatePropagation()
    cancel()
  }
  const lost = () => tabDrag.key !== null && press && cancel()

  const offs: (() => void)[] = []
  let gone = false
  const keep = (off: () => void) => (gone ? off() : void offs.push(off))
  onMounted(() => {
    const strip = tablist.value
    strip?.addEventListener('pointerdown', down)
    strip?.addEventListener('mousedown', pressed)
    window.addEventListener('pointermove', move, true)
    window.addEventListener('pointerup', up, true)
    window.addEventListener('pointercancel', lost, true)
    window.addEventListener('keydown', escape, true)
    keep(() => {
      strip?.removeEventListener('pointerdown', down)
      strip?.removeEventListener('mousedown', pressed)
      window.removeEventListener('pointermove', move, true)
      window.removeEventListener('pointerup', up, true)
      window.removeEventListener('pointercancel', lost, true)
      window.removeEventListener('keydown', escape, true)
    })
    void hearDrags((x, y) => {
      const index = onStrip(x, y)
      return { strip: index !== null, index }
    }).then(keep, () => {})
    void listen<{ from: string; active: boolean }>(TAB_DRAG_EVENT, (e) => (tabDrag.coming = e.payload.active && e.payload.from !== windowLabel())).then(keep, () => {})
  })
  onBeforeUnmount(() => {
    gone = true
    cancel()
    offs.splice(0).forEach((off) => off())
  })
}
