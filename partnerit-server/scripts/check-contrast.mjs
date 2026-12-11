// `npm run check:contrast`: the colour roles of app/assets/css/tokens.css against WCAG 2.2 contrast limits, in the light
// and in the dark theme. Text needs 4.5:1 on the surface it is drawn on; the boundary of a control, an icon that carries a
// state, and the focus ring need 3:1 against what is next to them. The script also fails when one of the three mapping
// blocks (light, dark media query, light-dark()) does not map every role. Exit code 1 on any failure.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const css = readFileSync(fileURLToPath(new URL('../app/assets/css/tokens.css', import.meta.url)), 'utf8')

const raw = { l: {}, d: {} }
for (const [, role, theme, value] of css.matchAll(/--([a-z0-9-]+)-([ld]):\s*(#[0-9a-fA-F]{6,8})\s*;/g)) raw[theme][role] = value
const roles = Object.keys(raw.l)

function channel(value) {
  const c = value / 255
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
}
function luminance(hex) {
  const n = parseInt(hex.slice(1, 7), 16)
  return 0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255)
}
function ratio(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

// [foreground, background, limit, what the pair is used for]
const TEXT = 4.5
const NON_TEXT = 3
const pairs = [
  ['text', 'bg', TEXT, 'text on the page background'],
  ['text', 'surface', TEXT, 'text on a surface (table, panel, field)'],
  ['text', 'surface-2', TEXT, 'text on a table header or a hovered row'],
  ['text', 'surface-3', TEXT, 'text on a pressed control'],
  ['text-muted', 'bg', TEXT, 'secondary text on the page background'],
  ['text-muted', 'surface', TEXT, 'secondary text on a surface'],
  ['text-muted', 'surface-2', TEXT, 'secondary text on a table header'],
  ['accent', 'bg', TEXT, 'a link on the page background'],
  ['accent', 'surface', TEXT, 'a link on a surface'],
  ['accent', 'surface-2', TEXT, 'a link in a hovered row'],
  ['accent', 'accent-soft', TEXT, 'an informational state label'],
  ['on-accent', 'accent-fill', TEXT, 'the label of a primary button'],
  ['on-danger', 'danger-fill', TEXT, 'the label of a destructive button'],
  ['danger', 'surface', TEXT, 'an error message on a surface'],
  ['danger', 'bg', TEXT, 'an error message on the page background'],
  ['danger', 'danger-soft', TEXT, 'a danger state label'],
  ['warning', 'surface', TEXT, 'a warning on a surface'],
  ['warning', 'surface-2', TEXT, 'a warning in a hovered row (the duplicate keys of a host)'],
  ['warning', 'warning-soft', TEXT, 'a warning state label'],
  ['success', 'surface', TEXT, 'a success message on a surface'],
  ['success', 'success-soft', TEXT, 'a success state label'],
  ['text', 'accent-soft', TEXT, 'text of an informational notice'],
  ['text', 'danger-soft', TEXT, 'text of an error notice'],
  ['text', 'warning-soft', TEXT, 'text of a warning notice'],
  ['text', 'success-soft', TEXT, 'text of a success notice'],
  ['text-muted', 'surface-3', TEXT, 'a neutral state label'],
  ['border-strong', 'surface', NON_TEXT, 'the boundary of a field or a button on a surface'],
  ['border-strong', 'bg', NON_TEXT, 'the boundary of a field or a button on the page background'],
  ['border-strong', 'surface-2', NON_TEXT, 'the boundary of a control on a table header'],
  ['accent', 'surface', NON_TEXT, 'the focus ring and the current-page bar on a surface'],
  ['accent', 'bg', NON_TEXT, 'the focus ring on the page background'],
  ['accent', 'surface-3', NON_TEXT, 'the fill of a report bar on its track'],
  ['accent-fill', 'surface', NON_TEXT, 'a primary button against the surface around it'],
  ['accent-fill', 'bg', NON_TEXT, 'a primary button against the page background'],
  ['danger-fill', 'surface', NON_TEXT, 'a destructive button against the surface around it'],
]

let failures = 0
const fail = (message) => {
  console.error(`FAIL: ${message}`)
  failures++
}

for (const role of roles) if (!(role in raw.d)) fail(`--${role} has a light value and no dark value`)
for (const role of Object.keys(raw.d)) if (!(role in raw.l)) fail(`--${role} has a dark value and no light value`)

// The three mapping blocks must map every role.
const light = [...css.matchAll(/--([a-z0-9-]+):\s*var\(--\1-l\)\s*;/g)].map((m) => m[1])
const dark = [...css.matchAll(/--([a-z0-9-]+):\s*var\(--\1-d\)\s*;/g)].map((m) => m[1])
const both = [...css.matchAll(/--([a-z0-9-]+):\s*light-dark\(var\(--\1-l\),\s*var\(--\1-d\)\)\s*;/g)].map((m) => m[1])
for (const [name, mapped] of [['light', light], ['dark (media query)', dark], ['light-dark()', both]]) {
  for (const role of roles) if (!mapped.includes(role)) fail(`the ${name} mapping does not map --${role}`)
}
const forced = css.slice(css.indexOf('forced-colors: active'))
for (const role of roles) if (role !== 'backdrop' && !new RegExp(`--${role}:\\s*[A-Z][A-Za-z]+;`).test(forced)) fail(`the forced-colours mapping gives --${role} no system colour`)

let worst = { l: Infinity, d: Infinity }
for (const [fg, bg, limit, what] of pairs) {
  for (const theme of ['l', 'd']) {
    if (!raw[theme][fg] || !raw[theme][bg]) {
      fail(`unknown role in the pair ${fg} / ${bg}`)
      continue
    }
    const r = ratio(raw[theme][fg], raw[theme][bg])
    worst[theme] = Math.min(worst[theme], r / limit)
    const line = `${theme === 'l' ? 'light' : 'dark '}  ${r.toFixed(2).padStart(5)}:1  (limit ${limit})  ${fg} on ${bg}: ${what}`
    if (r < limit) fail(line)
    else if (process.argv.includes('--all')) console.log(`ok    ${line}`)
  }
}

if (failures > 0) {
  console.error(`contrast check failed: ${failures} problem(s)`)
  process.exit(1)
}
console.log(`contrast OK: ${pairs.length} pairs in both themes, ${roles.length} roles mapped in the light, dark, light-dark() and forced-colours blocks`)
