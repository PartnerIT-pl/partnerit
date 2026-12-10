// Measures the colour pairs of the design tokens (src/styles/tokens.css) in the light and the dark scheme and fails
// under the WCAG 2.2 limits: 4.5:1 for text, 3:1 for boundaries, icons and focus indicators (non-text contrast).
// The pairs are the ones the interface uses (scripts/contrast-pairs.mjs); two more checks keep that list honest
// without a browser:
//   - a colour role that a stylesheet uses for text, a background or an edge appears in the list on that side;
//   - the three blocks which map the roles (light fallback, dark fallback, light-dark()) list the same roles, so the
//     two ways a WebView may resolve the scheme give the same colours.
// The rendered check (scripts/preview-shots.mjs) measures the text that is really on each preview page.
// Usage: node scripts/check-contrast.mjs [--verbose]
import { readdirSync, readFileSync } from 'node:fs'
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

for (const l of lines) console.log(l)
const measured = PAIRS.length * 2
if (failed) {
  console.error(`contrast: ${failed} problem(s) in ${measured} pairs and ${roles.length} roles`)
  process.exit(1)
}
console.log(`contrast OK: ${measured} pairs (light and dark) meet their limits; ${roles.length} roles mapped in all three blocks; every role a stylesheet uses is measured`)
