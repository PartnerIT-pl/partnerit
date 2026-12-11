// The palette of the desktop theme the window follows (today: Omarchy; src-tauri/src/desktop_theme.rs). The window sends
// the palette in the `desktop_theme_changed` event, `null` when there is nothing to follow (another desktop, the switch
// is off, the palette is unreadable). This store receives it and applies it: desktop-palette.mjs maps it onto the
// colour roles of styles/tokens.css and holds it to the contrast pairs, and the roles are set as custom properties on
// the root element (through the CSSOM, which the window's style policy allows; a `style` attribute it would not).
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import { mapPalette, ROLES } from './desktop-palette.mjs'

export const DESKTOP_THEME_EVENT = 'desktop_theme_changed'
/** Dispatched on `window` after the colour roles changed, for what reads them from script (the terminals). */
export const TOKENS_CHANGED_EVENT = 'partnerit:tokens-changed'

export interface DesktopPalette {
  /** The desktop the palette comes from (`omarchy`). */
  source: string
  /** The theme's slug, when known. */
  name: string | null
  mode: 'light' | 'dark'
  /** Named colours as lowercase `#rrggbb`: `background`, `foreground`, `accent`, `red`, `bright_red`, ... */
  colors: Record<string, string>
}

export interface DesktopThemeSettings {
  /** The desktop's theme files were found on this machine. */
  detected: boolean
  /** Following the desktop theme is on (the default). */
  enabled: boolean
}

/**
 * What colours the window shows now:
 * - `own`: its own (no palette, or the switch is off);
 * - `theme`: the desktop theme's;
 * - `forced`: the system's contrast colours (forced colours), which win over a theme;
 * - `unreadable`: the theme's colours could not be brought to the contrast limits, so the window keeps its own.
 */
export type ThemeInForce = 'own' | 'theme' | 'forced' | 'unreadable'

export const desktopTheme = reactive({
  /** What to apply now; null: use the window's own colours. */
  palette: null as DesktopPalette | null,
  settings: { detected: false, enabled: true } as DesktopThemeSettings,
  inForce: 'own' as ThemeInForce,
})

const forcedColors = window.matchMedia('(forced-colors: active)')
const moreContrast = window.matchMedia('(prefers-contrast: more)')
/** The custom properties this module set on the root, to take back. */
const PROPERTIES = [...ROLES.map((r) => `--${r}`), '--backdrop', '--shadow', 'color-scheme']

function clear(root: HTMLElement): void {
  for (const p of PROPERTIES) root.style.removeProperty(p)
  delete root.dataset.desktopTheme
}

/**
 * Sets the roles from the palette, or takes them back. Forced colours win over the theme (their own block in
 * tokens.css then carries every role); a request for more contrast holds the theme to 7:1 for text and 4.5:1 for
 * boundaries instead of 4.5:1 and 3:1 (WCAG 1.4.6), as the terminals do (terminal-session.ts).
 */
function apply(): void {
  const root = document.documentElement
  const palette = desktopTheme.palette
  clear(root)
  let inForce: ThemeInForce = 'own'
  if (palette && forcedColors.matches) inForce = 'forced'
  else if (palette) {
    const style = getComputedStyle(root)
    const own = (role: string, scheme: 'l' | 'd') => style.getPropertyValue(`--${role}-${scheme}`).trim().toLowerCase() || undefined
    const mapped = mapPalette(palette, own, moreContrast.matches ? { text: 7, nonText: 4.5 } : {})
    if (mapped.failures.length) {
      console.warn(`desktop theme ${palette.name ?? ''}: kept the window's own colours, ${mapped.failures.length} pair(s) under the limit: ${mapped.failures.join('; ')}`)
      inForce = 'unreadable'
    } else {
      const s = mapped.scheme === 'light' ? 'l' : 'd'
      // The scheme of the theme, not of the system: light-dark(), the scrollbars and the native controls follow it.
      root.style.setProperty('color-scheme', mapped.scheme)
      for (const [role, value] of Object.entries(mapped.tokens)) root.style.setProperty(`--${role}`, value)
      root.style.setProperty('--backdrop', `var(--backdrop-${s})`)
      root.style.setProperty('--shadow', `var(--shadow-${s})`)
      root.dataset.desktopTheme = palette.name ?? palette.source
      inForce = 'theme'
    }
  }
  desktopTheme.inForce = inForce
  window.dispatchEvent(new Event(TOKENS_CHANGED_EVENT))
}

let applying = false
function startApplying(): void {
  if (applying) return
  applying = true
  watch(() => desktopTheme.palette, apply, { immediate: true })
  forcedColors.addEventListener('change', apply)
  moreContrast.addEventListener('change', apply)
}

async function readSettings(): Promise<void> {
  desktopTheme.settings = await invoke<DesktopThemeSettings>('desktop_theme_settings')
}

/** Subscribes first, then reads, so a switch between the two is not lost. */
export async function initDesktopTheme(): Promise<void> {
  startApplying()
  await listen<DesktopPalette | null>(DESKTOP_THEME_EVENT, (e) => {
    desktopTheme.palette = e.payload
    void readSettings()
  })
  desktopTheme.palette = await invoke<DesktopPalette | null>('desktop_theme_get')
  await readSettings()
}

/** Turns following the desktop theme on or off; the window answers with the event. */
export async function setDesktopThemeEnabled(enabled: boolean): Promise<void> {
  await invoke<void>('desktop_theme_set_enabled', { enabled })
  await readSettings()
}

/** The theme's name for people: `tokyo-night` reads "Tokyo Night". */
export function themeTitle(palette: DesktopPalette | null): string | null {
  const slug = palette?.name
  if (!slug) return null
  return slug
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(' ')
}
