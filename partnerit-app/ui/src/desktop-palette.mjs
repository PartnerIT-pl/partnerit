// The mapping of a desktop theme's palette (today Omarchy's `colors.toml`, read by src-tauri/src/desktop_theme.rs) onto
// the window's colour roles (src/styles/tokens.css). Plain .mjs without the DOM, so that the page (desktop-theme.ts)
// and the contrast check (scripts/check-contrast.mjs) run the very same code; the types are in desktop-palette.d.mts.
//
// Three steps:
//   1. resolve: the palette's own names, with the aliases Omarchy itself accepts (`omarchy-theme-color`: the legacy
//      `color0`..`color15`, `purple`, `selection_background`), so a user theme written in the old form maps too;
//   2. map: each role takes its palette key; a key the theme does not have falls back to the window's own value of
//      that role in the theme's scheme (light or dark), and the roles that are a relation between others (the quiet
//      band, the separator, the tints) are mixed from the roles already mapped;
//   3. hold to the contrast pairs (contrast-pairs.mjs, the same list check-contrast.mjs measures the window's own
//      tokens with): a role that fails a pair has its lightness moved, in OKLab with its hue kept, by the least amount
//      that passes. The backgrounds are never moved, so the theme's surfaces stay what the user chose; text, accents
//      and tints move. A pair that still fails is reported, and the page then keeps the window's own colours instead
//      of showing text nobody can read.
// The colours are computed here, as hex values, not with CSS color-mix() or relative colours: the page needs the
// numbers to measure, and the Color guide of Chrome's Modern Web Guidance advises against moving lightness with
// relative colour syntax while browsers do not map colours into the gamut (we clip chroma ourselves, below).
import { NON_TEXT, PAIRS, TEXT, ratio } from './contrast-pairs.mjs'

/** The colour roles the mapping sets (every role of tokens.css that holds a plain colour). */
export const ROLES = [
  'bg', 'surface', 'surface-2', 'surface-3', 'text', 'text-muted', 'border', 'border-strong', 'accent', 'accent-fill', 'on-accent',
  'focus', 'danger', 'warning', 'success', 'danger-soft', 'warning-soft', 'success-soft', 'accent-soft',
  'term-bg', 'term-fg', 'term-cursor', 'term-selection', 'term-match',
  ...Array.from({ length: 16 }, (_, i) => `term-${i}`),
]

// ---- OKLab (Björn Ottosson's definition), from and to sRGB `#rrggbb`
const toLinear = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
const toGamma = (v) => (v <= 0.0031308 ? 12.92 * v : 1.055 * v ** (1 / 2.4) - 0.055)

/** @param {string} hex */
export function toOklab(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => toLinear(parseInt(hex.slice(i, i + 2), 16) / 255))
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b)
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b)
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)
  return [0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s, 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s, 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s]
}

function linearRgb([L, a, b]) {
  const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s = (L - 0.0894841775 * a - 1.291485548 * b) ** 3
  return [4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s, -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s, -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s]
}

const inGamut = (rgb) => rgb.every((v) => v >= -1e-4 && v <= 1 + 1e-4)

/** An OKLab colour as `#rrggbb`; out of the sRGB gamut, its chroma is reduced (lightness and hue kept) until it fits. */
export function fromOklab([L, a, b]) {
  L = Math.min(1, Math.max(0, L))
  let rgb = linearRgb([L, a, b])
  if (!inGamut(rgb)) {
    let lo = 0
    let hi = 1
    for (let i = 0; i < 24; i++) {
      const k = (lo + hi) / 2
      if (inGamut(linearRgb([L, a * k, b * k]))) lo = k
      else hi = k
    }
    rgb = linearRgb([L, a * lo, b * lo])
  }
  return '#' + rgb.map((v) => Math.round(Math.min(1, Math.max(0, toGamma(Math.min(1, Math.max(0, v))))) * 255).toString(16).padStart(2, '0')).join('')
}

/** `a` mixed with `b`, `share` of `b` (0..1), in OKLab, like CSS `color-mix(in oklab, a, b share)`. */
export function mix(a, b, share) {
  const x = toOklab(a)
  const y = toOklab(b)
  return fromOklab(x.map((v, i) => v + (y[i] - v) * share))
}

/**
 * The colour with its OKLab lightness moved by the least amount that makes every pair `[other, limit]` pass, or null
 * when no lightness does. Both directions are tried; the hue stays.
 * @param {string} colour
 * @param {[string, number][]} against
 */
export function lift(colour, against) {
  const passes = (c) => against.every(([other, min]) => ratio(c, other) >= min)
  if (passes(colour)) return colour
  const [L, a, b] = toOklab(colour)
  for (let step = 1; step <= 200; step++) {
    const d = step * 0.005
    const found = [L + d, L - d].filter((v) => v >= 0 && v <= 1).map((v) => fromOklab([v, a, b])).filter(passes)
    // Of the two, the one with more contrast against the first pair's colour (the nearer edge of the range).
    if (found.length) return found.sort((p, q) => ratio(q, against[0][0]) - ratio(p, against[0][0]))[0]
    if (L + d > 1 && L - d < 0) break
  }
  return null
}

const HEX = /^#[0-9a-f]{6}$/

/**
 * The palette's colours under the names the mapping reads, with the aliases Omarchy accepts for themes written before
 * its semantic palette (`omarchy-theme-color`). Nothing is invented here: a name with no source stays missing.
 * @param {Record<string, string>} colors
 */
export function resolvePalette(colors) {
  /** @type {Record<string, string>} */
  const c = {}
  for (const [k, v] of Object.entries(colors ?? {})) if (typeof v === 'string' && HEX.test(v.toLowerCase())) c[k] = v.toLowerCase()
  const pick = (...keys) => keys.map((k) => c[k]).find(Boolean)
  const ansi = ['red', 'green', 'yellow', 'blue', 'magenta', 'cyan']
  /** @type {Record<string, string | undefined>} */
  const out = {
    background: pick('background', 'color0'),
    foreground: pick('foreground', 'color7'),
    dark_background: pick('dark_background'),
    darker_background: pick('darker_background'),
    lighter_background: pick('lighter_background'),
    dark_foreground: pick('dark_foreground', 'color8'),
    bright_foreground: pick('bright_foreground', 'color15'),
    muted: pick('muted', 'color8', 'dark_foreground'),
    selection: pick('selection', 'selection_background'),
    accent: pick('accent', 'blue', 'color4'),
  }
  ansi.forEach((name, i) => {
    out[name] = pick(name, `color${i + 1}`, ...(name === 'magenta' ? ['purple'] : []))
    out[`bright_${name}`] = pick(`bright_${name}`, `color${i + 9}`, ...(name === 'magenta' ? ['bright_purple'] : []))
  })
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v))
}

/**
 * Where each role comes from: the palette keys in order of preference (after resolvePalette), for the scheme. A role
 * with no key in the theme takes the window's own value. The terminal's sixteen colours follow Omarchy's own terminal
 * templates (`default/themed/alacritty.toml.tpl`, `ghostty.conf.tpl`), so the window's terminal looks like the user's.
 * @param {'light' | 'dark'} scheme
 * @returns {Record<string, string[]>}
 */
export function sources(scheme) {
  return {
    // The window's frame (top bar, view heads) sits a step below the panels, as in the window's own palette.
    bg: ['dark_background'],
    surface: ['background'],
    // Hovered and pressed controls: one step away from the panels, towards the text (a raised step in a dark theme,
    // a recessed one in a light theme; Omarchy names the two by their use, not by their lightness).
    'surface-3': scheme === 'dark' ? ['lighter_background'] : ['darker_background', 'lighter_background'],
    text: ['foreground'],
    'text-muted': ['dark_foreground'],
    'border-strong': ['muted'],
    accent: ['accent'],
    'accent-fill': ['accent'],
    focus: ['accent'],
    danger: ['red'],
    warning: ['yellow'],
    success: ['green'],
    'term-bg': ['background'],
    'term-fg': ['foreground'],
    'term-cursor': ['bright_foreground', 'foreground'],
    'term-selection': ['selection'],
    'term-0': ['background'],
    'term-1': ['red'],
    'term-2': ['green'],
    'term-3': ['yellow'],
    'term-4': ['blue'],
    'term-5': ['magenta'],
    'term-6': ['cyan'],
    'term-7': ['foreground'],
    'term-8': ['muted'],
    'term-9': ['bright_red'],
    'term-10': ['bright_green'],
    'term-11': ['bright_yellow'],
    'term-12': ['bright_blue'],
    'term-13': ['bright_magenta'],
    'term-14': ['bright_cyan'],
    'term-15': ['bright_foreground'],
  }
}

/**
 * The order in which roles are held to their pairs. A role is checked against the roles already settled, so each
 * moves at most once: the backgrounds never move; then the text; then the tints and the selection, which give way
 * to the text on them; then the coloured text, which gives way to the backgrounds and its own tint; then the rest.
 */
const SETTLED = ['bg', 'surface', 'surface-2', 'surface-3', 'term-bg', 'on-accent']
const ORDER = [
  'text', 'term-fg', 'text-muted',
  'term-selection', 'term-match', 'border', 'accent-soft', 'danger-soft', 'warning-soft', 'success-soft',
  'accent', 'danger', 'warning', 'success',
  'accent-fill', 'focus', 'border-strong', 'term-cursor',
  ...Array.from({ length: 16 }, (_, i) => `term-${i}`),
]

/**
 * Maps a palette onto the window's roles.
 * @param {{ mode: 'light' | 'dark', colors: Record<string, string> }} palette
 * @param {(role: string, scheme: 'l' | 'd') => string | undefined} own  the window's own value of a role (tokens.css)
 * @param {{ text?: number, nonText?: number }} [limits]  4.5 and 3 by default; more under `prefers-contrast: more`
 */
export function mapPalette(palette, own, limits = {}) {
  const scheme = palette.mode === 'light' ? 'light' : 'dark'
  const s = scheme === 'light' ? 'l' : 'd'
  const text = limits.text ?? TEXT
  const nonText = limits.nonText ?? NON_TEXT
  const p = resolvePalette(palette.colors)
  /** @type {Record<string, string>} */
  const t = {}
  /** Roles that took the window's own value because the theme has no key for them. */
  const fallback = []
  for (const [role, keys] of Object.entries(sources(scheme))) {
    const value = keys.map((k) => p[k]).find(Boolean)
    if (value) t[role] = value
    else {
      const mine = own(role, s)
      if (mine) t[role] = mine
      fallback.push(role)
    }
  }
  // The relations: a quiet band halfway between the panels and the frame, a separator a little over halfway from the
  // panels to the control boundary, the tints a small share of their colour over the panels, and the label of a
  // primary button in the panels' colour (the theme's background on its accent, as Omarchy's own menus do).
  t['surface-2'] = mix(t.surface, t.bg, 0.5)
  t.border = mix(t.surface, t['border-strong'], 0.55)
  const tint = scheme === 'dark' ? 0.2 : 0.12
  for (const [soft, base] of [['accent-soft', 'accent'], ['danger-soft', 'danger'], ['warning-soft', 'warning'], ['success-soft', 'success']]) t[soft] = mix(t.surface, t[base], tint)
  t['on-accent'] = t.surface
  // The matches of a search in a terminal: a share of the warning colour over its background.
  t['term-match'] = mix(t['term-bg'], t.warning, 0.25)

  // ---- the contrast pairs
  const limitOf = (min) => (min === TEXT ? text : nonText)
  const settled = new Set(SETTLED)
  /** @type {{ role: string, from: string, to: string }[]} */
  const adjusted = []
  /** @type {string[]} */
  const failures = []
  for (const role of ORDER) {
    /** @type {[string, number][]} */
    const against = []
    for (const [fg, bg, min] of PAIRS) {
      if (fg === role && settled.has(bg)) against.push([t[bg], limitOf(min)])
      else if (bg === role && settled.has(fg)) against.push([t[fg], limitOf(min)])
    }
    settled.add(role)
    if (!against.length || !t[role]) continue
    const moved = lift(t[role], against)
    if (moved === null) continue
    if (moved !== t[role]) adjusted.push({ role, from: t[role], to: moved })
    t[role] = moved
  }
  for (const [fg, bg, min, what] of PAIRS) {
    if (!t[fg] || !t[bg]) continue
    const r = ratio(t[fg], t[bg])
    if (r < limitOf(min)) failures.push(`${fg} ${t[fg]} on ${bg} ${t[bg]} = ${r.toFixed(2)}:1 (min ${limitOf(min)}) ${what}`)
  }
  return { scheme, tokens: t, fallback, adjusted, failures }
}
