// The palette of the desktop theme the window follows (today: Omarchy; src-tauri/src/desktop_theme.rs). The window sends
// the palette in the `desktop_theme_changed` event, `null` when there is nothing to follow (another desktop, the switch
// is off, the palette is unreadable). This store only receives and exposes it; mapping it onto the design tokens is the
// job of the code that reads `desktopTheme.palette`.
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { reactive } from 'vue'

export const DESKTOP_THEME_EVENT = 'desktop_theme_changed'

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

export const desktopTheme = reactive({
  /** What to apply now; null: use the window's own colours. */
  palette: null as DesktopPalette | null,
  settings: { detected: false, enabled: true } as DesktopThemeSettings,
})

async function readSettings(): Promise<void> {
  desktopTheme.settings = await invoke<DesktopThemeSettings>('desktop_theme_settings')
}

/** Subscribes first, then reads, so a switch between the two is not lost. */
export async function initDesktopTheme(): Promise<void> {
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
