// Which newer platform features the WebView of this run has. The window runs in WebKitGTK (Linux, versions vary),
// WebView2 (Windows) and WKWebView (macOS), so every newer feature is an enhancement over a plain fallback: the page
// asks `has(name)` before it uses one, and the stylesheet guards its enhancements with `@supports` and
// `:root:not(.no-enhance)`. The development preview can force every answer to "missing" (`forceFallback`), or only
// the answers a given WebView lacks (`forceMissing`), so the fallbacks are rendered and checked in the same browser;
// the window itself never does.

export type Feature =
  | 'dialog'
  | 'closedBy'
  | 'popover'
  | 'popoverHint'
  | 'anchorPositioning'
  | 'interestFor'
  | 'invokerCommands'
  | 'focusgroup'
  | 'lightDark'
  | 'colorMix'
  | 'containerQueries'
  | 'hasSelector'
  | 'startingStyle'
  | 'allowDiscrete'
  | 'textWrap'
  | 'inert'
  | 'ariaNotify'
  | 'checkVisibility'
  | 'scrollbarColor'
  | 'focusVisible'
  | 'modalSelector'
  | 'resizeObserver'

const css = (text: string) => typeof CSS !== 'undefined' && typeof CSS.supports === 'function' && CSS.supports(text)

function probePopoverHint(): boolean {
  if (!Object.hasOwn(HTMLElement.prototype, 'popover')) return false
  const el = document.createElement('div')
  el.setAttribute('popover', 'hint')
  return (el as HTMLElement & { popover: string | null }).popover === 'hint'
}

function detect(): Record<Feature, boolean> {
  return {
    dialog: typeof HTMLDialogElement === 'function' && 'showModal' in HTMLDialogElement.prototype,
    closedBy: typeof HTMLDialogElement === 'function' && 'closedBy' in HTMLDialogElement.prototype,
    popover: Object.hasOwn(HTMLElement.prototype, 'popover'),
    popoverHint: probePopoverHint(),
    anchorPositioning: css('anchor-name: --a') && css('position-area: block-end'),
    interestFor: 'interestForElement' in HTMLButtonElement.prototype,
    invokerCommands: 'commandForElement' in HTMLButtonElement.prototype,
    focusgroup: 'focusGroup' in HTMLElement.prototype,
    lightDark: css('color: light-dark(#000, #fff)'),
    colorMix: css('color: color-mix(in oklab, #000, #fff)'),
    containerQueries: css('container-type: inline-size'),
    hasSelector: css('selector(:has(a))'),
    startingStyle: 'CSSStartingStyleRule' in window,
    allowDiscrete: css('transition-behavior: allow-discrete'),
    textWrap: css('text-wrap: balance'),
    inert: 'inert' in HTMLElement.prototype,
    ariaNotify: 'ariaNotify' in document,
    checkVisibility: 'checkVisibility' in Element.prototype,
    scrollbarColor: css('scrollbar-color: auto'),
    // What the plain fallbacks rest on; the page still works without them (base.css, notify.ts, ScrollArea.vue).
    focusVisible: css('selector(:focus-visible)'),
    modalSelector: css('selector(:modal)'),
    resizeObserver: typeof ResizeObserver === 'function',
  }
}

let detected: Record<Feature, boolean> | null = null
let forced = false
const missing = new Set<Feature>()

const raw = () => (detected ??= detect())

/** Whether the page may use `name` now (false for every feature while the fallbacks are forced). */
export function has(name: Feature): boolean {
  return !forced && !missing.has(name) && raw()[name]
}

/** The preview's switch: behave as a WebView that has none of the newer features. */
export function forceFallback(): void {
  forced = true
  document.documentElement.classList.add('no-enhance')
}

/**
 * The preview's finer switch: behave as a WebView that lacks the named features and has the rest, the mix a real
 * WebView is. Only for features the page asks about in script; the stylesheet's enhancements stay as the browser
 * supports them.
 */
export function forceMissing(names: Feature[]): void {
  for (const n of names) missing.add(n)
}

export const fallbackForced = () => forced

/** What this WebView supports, unforced (the window self-test prints it). */
export function featureReport(): Record<Feature, boolean> {
  return { ...raw() }
}

/** An element is rendered: works for docked panels and for elements in the top layer, where `offsetParent` is null. */
export function shown(el: Element | null | undefined): boolean {
  if (!el) return false
  if ('checkVisibility' in el) return (el as Element & { checkVisibility(): boolean }).checkVisibility()
  return (el as HTMLElement).getClientRects().length > 0
}
