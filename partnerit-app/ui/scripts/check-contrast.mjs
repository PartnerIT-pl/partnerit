// Measures the colour pairs of the design tokens (src/styles/tokens.css) in the light and the dark scheme and fails
// under the WCAG 2.2 limits: 4.5:1 for text, 3:1 for boundaries, icons and focus indicators (non-text contrast).
// The pairs are the ones the interface uses (scripts/contrast-pairs.mjs); two more checks keep that list honest
// without a browser:
//   - a colour role that a stylesheet uses for text, a background or an edge appears in the list on that side;
//   - the three blocks which map the roles (light fallback, dark fallback, light-dark()) list the same roles, so the
//     two ways a WebView may resolve the scheme give the same colours.
// The rendered check (scripts/preview-shots.mjs) measures the text that is really on each preview page.
// A third check holds the desktop themes the window can follow to the same pairs: the mapping of a theme's palette onto
// the roles (src/desktop-palette.mjs, the code the page runs) over the preview's theme fixtures, at the usual limits and
// at the limits of `prefers-contrast: more`.
// Usage: node scripts/check-contrast.mjs [--verbose] [--omarchy-dir <dir with <theme>/colors.toml>]
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { mapPalette, ROLES } from '../src/desktop-palette.mjs'
import { PAIRS, ratio, readTokens } from './contrast-pairs.mjs'

const verbose = process.argv.includes('--verbose')
const { raw, css } = readTokens()

let failed = 0
const lines = []
for (const scheme of ['l', 'd']) {
  const name = scheme === 'l' ? 'light' : 'dark'
  for (const [fg, bg, min, what] of PAIRS) {
    const a = raw[scheme].get(fg)
    const b = raw[scheme].get(bg)
    if (!a || !b) {
      lines.push(`FAIL ${name}: ${fg} on ${bg}: missing token`)
      failed++
      continue
    }
    const r = ratio(a, b)
    const ok = r >= min
    if (!ok) failed++
    if (!ok || verbose) lines.push(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${fg} ${a} on ${bg} ${b} = ${r.toFixed(2)}:1 (min ${min}) ${what}`)
  }
}

// ---- the roles the stylesheets use are in the list
const roles = [...raw.l.keys()].filter((k) => raw.d.has(k))
const styles = new URL('../src/styles/', import.meta.url)
const used = { text: new Set(), background: new Set(), edge: new Set() }
for (const file of readdirSync(styles)) {
  if (file === 'tokens.css' || !file.endsWith('.css')) continue
  const text = readFileSync(new URL(file, styles), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
  for (const m of text.matchAll(/([a-z-]+)\s*:\s*([^;{}]+);/g)) {
    const side = m[1] === 'color' ? 'text' : /^background(-color)?$/.test(m[1]) ? 'background' : /^(border|outline)/.test(m[1]) ? 'edge' : null
    if (!side) continue
    for (const v of m[2].matchAll(/var\(--([a-z0-9-]+)\)/g)) if (roles.includes(v[1])) used[side].add(v[1])
  }
}
// Not held to a limit, each for its reason.
const EXEMPT = {
  // A separator between areas that are also told apart by their place and their own background; controls use
  // border-strong (WCAG 1.4.11 covers what is needed to identify a control, not decorative lines).
  edge: new Set(['border']),
  // Behind a modal dialog; nothing is read through it.
  background: new Set(['backdrop']),
  text: new Set(),
}
const listed = {
  text: new Set(PAIRS.map((p) => p[0])),
  edge: new Set(PAIRS.map((p) => p[0])),
  background: new Set(PAIRS.map((p) => p[1])),
}
for (const side of ['text', 'background', 'edge']) {
  const missing = [...used[side]].filter((r) => !listed[side].has(r) && !EXEMPT[side].has(r))
  if (missing.length) {
    failed++
    lines.push(`FAIL a stylesheet uses ${missing.join(', ')} as ${side}, but no measured pair has ${missing.length > 1 ? 'them' : 'it'} on that side (scripts/contrast-pairs.mjs)`)
  }
}

// ---- the three mapping blocks list the same roles: every role with a light and a dark value
const strip = css.replace(/\/\*[\s\S]*?\*\//g, '')
const mapped = (re) => new Set([...strip.matchAll(re)].filter((m) => m[1] === m[2] && (m[3] === undefined || m[3] === m[1])).map((m) => m[1]))
const light = mapped(/--([a-z0-9-]+):\s*var\(--([a-z0-9-]+)-l\)/g)
const dark = mapped(/--([a-z0-9-]+):\s*var\(--([a-z0-9-]+)-d\)/g)
const both = mapped(/--([a-z0-9-]+):\s*light-dark\(var\(--([a-z0-9-]+)-l\),\s*var\(--([a-z0-9-]+)-d\)\)/g)
for (const [block, set] of [['light fallback', light], ['dark fallback', dark], ['light-dark()', both]]) {
  const missing = roles.filter((r) => !set.has(r))
  if (missing.length) {
    failed++
    lines.push(`FAIL the ${block} block does not map: ${missing.join(', ')}`)
  }
}

// ---- desktop themes: the mapping of a theme's palette onto the roles (src/desktop-palette.mjs) meets the same pairs
// The mapping sets every plain colour role of tokens.css, and no other.
const plain = roles.filter((r) => !['backdrop', 'shadow'].includes(r))
const unmapped = plain.filter((r) => !ROLES.includes(r))
const unknown = ROLES.filter((r) => !roles.includes(r))
if (unmapped.length || unknown.length) {
  failed++
  lines.push(`FAIL the desktop-theme mapping (src/desktop-palette.mjs ROLES) ${unmapped.length ? `does not set ${unmapped.join(', ')}` : ''}${unknown.length ? ` sets roles tokens.css does not have: ${unknown.join(', ')}` : ''}`)
}
// The preview's fixtures (copies of real Omarchy themes, and one in the legacy ANSI form), and with
// --omarchy-dir <dir> every <dir>/<theme>/colors.toml (for example /usr/share/omarchy/themes), read only.
const themes = Object.entries(JSON.parse(readFileSync(new URL('../src/preview/omarchy-themes.json', import.meta.url), 'utf8')))
const dirArg = process.argv.indexOf('--omarchy-dir')
if (dirArg > 0) {
  const dir = process.argv[dirArg + 1]
  for (const name of readdirSync(dir).sort()) {
    let text
    try {
      text = readFileSync(join(dir, name, 'colors.toml'), 'utf8')
    } catch {
      continue
    }
    const colors = {}
    let mode = 'dark'
    for (const m of text.matchAll(/^\s*([A-Za-z0-9_]+)\s*=\s*["']([^"']*)["']/gm)) {
      if (m[1] === 'mode') mode = m[2].toLowerCase() === 'light' ? 'light' : 'dark'
      else if (/^#[0-9a-fA-F]{6}$/.test(m[2])) colors[m[1]] = m[2].toLowerCase()
    }
    themes.push([`${name} (${dir})`, { mode, colors }])
  }
}
const own = (role, scheme) => raw[scheme].get(role)
const LIMITS = [
  ['', {}],
  [' with more contrast', { text: 7, nonText: 4.5 }],
]
let mappings = 0
for (const [name, palette] of themes) {
  for (const [label, limits] of LIMITS) {
    const m = mapPalette(palette, own, limits)
    mappings++
    for (const f of m.failures) lines.push(`FAIL theme ${name}${label}: ${f}`)
    if (m.failures.length) failed++
    if (verbose && !label) lines.push(`ok   theme ${name}: ${m.scheme}, ${m.adjusted.length} role(s) moved to meet a pair${m.adjusted.length ? ` (${m.adjusted.map((a) => `${a.role} ${a.from}->${a.to}`).join(', ')})` : ''}${m.fallback.length ? `; the window's own value for ${m.fallback.join(', ')}` : ''}`)
  }
}

for (const l of lines) console.log(l)
const measured = PAIRS.length * 2
if (failed) {
  console.error(`contrast: ${failed} problem(s) in ${measured} pairs and ${roles.length} roles, ${mappings} desktop-theme mapping(s)`)
  process.exit(1)
}
console.log(`contrast OK: ${measured} pairs (light and dark) meet their limits; ${roles.length} roles mapped in all three blocks; every role a stylesheet uses is measured; ${themes.length} desktop theme(s) map onto the roles and meet all ${PAIRS.length} pairs, also with more contrast (7:1 and 4.5:1)`)
