// The mark of each agent CLI, shown next to the CLI's name wherever the window offers or names one (the Start agent
// dialog, an agent's tab, the dialogs that pick an agent). Decorative: the name is always there as text.
// The files are their sources' own, except the neutral letters for Grok Build and Antigravity CLI (src/assets/cli-icons/NOTICE), inserted as markup rather than as images: the
// window's policy allows images from the page itself only, Vite would inline small files as data: addresses, and the
// Codex mark and our two letters are drawn in currentColor, which only markup in the page can follow. scripts/check-cli-marks.mjs holds the
// files to shapes and fill colours in every build.
import { ref } from 'vue'
import antigravity from './assets/cli-icons/antigravity.svg?raw'
import claude from './assets/cli-icons/claude.svg?raw'
import codex from './assets/cli-icons/codex.svg?raw'
import copilot from './assets/cli-icons/copilot.svg?raw'
import copilotLight from './assets/cli-icons/copilot_light.svg?raw'
import opencode from './assets/cli-icons/opencode.svg?raw'
import opencodeLight from './assets/cli-icons/opencode_light.svg?raw'
import grok from './assets/cli-icons/grok.svg?raw'
import pi from './assets/cli-icons/pi.svg?raw'
import type { AgentCli } from './api'
import { TOKENS_CHANGED_EVENT } from './desktop-theme'

/** The markup without the XML declaration and the white space between elements, which would add text to a label. */
const markup = (svg: string) => svg.replace(/^<\?xml[^>]*\?>/, '').replace(/>\s+</g, '><').trim()

/** Per scheme of the page: the light and the dark variant (Material Icon Theme's `_light` files are for light pages). */
const MARKS: Record<AgentCli, { light: string; dark: string }> = {
  claude: { light: markup(claude), dark: markup(claude) },
  copilot: { light: markup(copilotLight), dark: markup(copilot) },
  codex: { light: markup(codex), dark: markup(codex) },
  opencode: { light: markup(opencodeLight), dark: markup(opencode) },
  pi: { light: markup(pi), dark: markup(pi) },
  grok: { light: markup(grok), dark: markup(grok) },
  antigravity: { light: markup(antigravity), dark: markup(antigravity) },
}

/**
 * The scheme the page is drawn in: a desktop theme's own (desktop-theme.ts sets `color-scheme` on the root), otherwise
 * the system's. Forced colours take the theme back, and the system then reports the forced palette's scheme.
 */
const darkQuery = window.matchMedia('(prefers-color-scheme: dark)')
function readScheme(): 'light' | 'dark' {
  const set = document.documentElement.style.getPropertyValue('color-scheme').trim()
  if (set === 'light' || set === 'dark') return set
  return darkQuery.matches ? 'dark' : 'light'
}
const scheme = ref(readScheme())
const update = () => (scheme.value = readScheme())
darkQuery.addEventListener('change', update)
window.addEventListener(TOKENS_CHANGED_EVENT, update)

/** The mark's markup for the page's scheme now; null for a CLI the window does not know (a newer core's). */
export function cliMark(cli: string): string | null {
  const m = (MARKS as Record<string, { light: string; dark: string }>)[cli]
  return m ? m[scheme.value] : null
}
