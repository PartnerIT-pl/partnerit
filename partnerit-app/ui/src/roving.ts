// One tab stop for a composite widget (toolbar, tablist, menu), with the arrow keys, Home and End moving between its
// items. Where the WebView has native `focusgroup` the attribute does it and this script stays out of the way
// (ui-components/toolbar, tabs, menu); elsewhere it keeps exactly one item at tabindex 0.
import { onBeforeUnmount, onMounted, onUpdated, type Ref } from 'vue'
import { has } from './features'

export interface RovingOptions {
  /** Selector of the items inside the container. */
  items: string
  orientation?: 'horizontal' | 'vertical'
  /** The native value, e.g. `toolbar wrap`; without it the script is always used. */
  focusgroup?: string
  /** The item that should hold the tab stop when focus is elsewhere (the selected tab). */
  current?: () => HTMLElement | null
  /** Called after the keyboard moved focus to an item (a tablist selects it). */
  onMove?: (el: HTMLElement) => void
}

/** A letter goes to the next item of a menu that starts with it. False when the key is no letter or no item has it. */
export function toLetter(e: KeyboardEvent, all: HTMLElement[]): boolean {
  if (e.key.length !== 1 || e.key === ' ' || e.ctrlKey || e.altKey || e.metaKey) return false
  const at = all.indexOf(document.activeElement as HTMLElement)
  const start = e.key.toLocaleLowerCase()
  const next = [...all.slice(at + 1), ...all.slice(0, at + 1)].find((el) => el.textContent?.trim().toLocaleLowerCase().startsWith(start))
  if (!next) return false
  e.preventDefault()
  next.focus()
  return true
}

export function useRoving(container: Ref<HTMLElement | null>, o: RovingOptions) {
  let native = false
  let bound: HTMLElement | null = null

  const items = () =>
    [...(container.value?.querySelectorAll<HTMLElement>(o.items) ?? [])].filter((el) => !el.hidden && el.getClientRects().length > 0)

  function sync(): void {
    if (native) return
    const list = items()
    if (!list.length) return
    const active = document.activeElement as HTMLElement | null
    const preferred = o.current?.() ?? null
    const keep =
      list.find((el) => el === active) ??
      (preferred && list.includes(preferred) ? preferred : null) ??
      list.find((el) => el.tabIndex === 0) ??
      list[0]
    for (const el of list) el.tabIndex = el === keep ? 0 : -1
  }

  function onKey(e: KeyboardEvent): void {
    if (e.altKey || e.ctrlKey || e.metaKey) return
    const list = items()
    const i = list.indexOf(document.activeElement as HTMLElement)
    if (i < 0) return
    const horizontal = (o.orientation ?? 'horizontal') === 'horizontal'
    const rtl = horizontal && getComputedStyle(container.value!).direction === 'rtl'
    const forward = horizontal ? (rtl ? 'ArrowLeft' : 'ArrowRight') : 'ArrowDown'
    const back = horizontal ? (rtl ? 'ArrowRight' : 'ArrowLeft') : 'ArrowUp'
    let next: number
    if (e.key === forward) next = (i + 1) % list.length
    else if (e.key === back) next = (i - 1 + list.length) % list.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = list.length - 1
    else return
    e.preventDefault()
    const el = list[next]
    for (const x of list) x.tabIndex = x === el ? 0 : -1
    el.focus()
    o.onMove?.(el)
  }

  function onNativeFocus(e: FocusEvent): void {
    const el = (e.target as HTMLElement).closest<HTMLElement>(o.items)
    if (el && o.onMove) o.onMove(el)
  }

  function unbind(): void {
    bound?.removeEventListener('keydown', onKey)
    bound?.removeEventListener('focusin', sync)
    bound?.removeEventListener('focusin', onNativeFocus)
    bound = null
  }

  /** Binds to the container; again when it appears later or is replaced (a container rendered once data is loaded). */
  function bind(): void {
    const c = container.value
    if (c === bound) return
    unbind()
    if (!c) return
    bound = c
    if (o.focusgroup && has('focusgroup')) {
      native = true
      c.setAttribute('focusgroup', o.focusgroup)
      c.addEventListener('focusin', onNativeFocus)
      return
    }
    c.addEventListener('keydown', onKey)
    c.addEventListener('focusin', sync)
    sync()
  }

  onMounted(bind)
  onUpdated(() => {
    bind()
    sync()
  })
  onBeforeUnmount(unbind)

  return { sync, items }
}
