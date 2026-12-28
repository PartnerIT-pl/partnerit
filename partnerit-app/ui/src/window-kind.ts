// Which window this page is in. The main window and a window of tabs (`tab-<n>`, src-tauri/src/tab_windows.rs) show the same
// page; a window of tabs has the strip, the panes and the questions of its own tabs, and everything else of the workspace stays
// in the main window, which it asks to open it (`inMain`, tab-moves.ts).
type Internals = { metadata?: { currentWindow?: { label?: string } } }

/** This window's label: `main`, `display-<n>` or `tab-<n>`. */
export const windowLabel = (): string => (globalThis as { __TAURI_INTERNALS__?: Internals }).__TAURI_INTERNALS__?.metadata?.currentWindow?.label ?? 'main'
export const isTabWindow = (): boolean => windowLabel().startsWith('tab-')
