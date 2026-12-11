// The colour pairs and the contrast formula live in src/contrast-pairs.mjs, which the page uses as well (the mapping of a
// desktop theme, src/desktop-palette.mjs); this file adds what only the checks need: the raw values of tokens.css.
import { readFileSync } from 'node:fs'

export { NON_TEXT, PAIRS, TEXT, luminance, ratio } from '../src/contrast-pairs.mjs'

/** The raw values of the roles: { l: Map(role -> #rrggbb), d: Map(...) }, and the stylesheet's text. */
export function readTokens() {
  const css = readFileSync(new URL('../src/styles/tokens.css', import.meta.url), 'utf8')
  const raw = { l: new Map(), d: new Map() }
  for (const m of css.matchAll(/--([a-z0-9-]+)-([ld]):\s*(#[0-9a-fA-F]{6})\b/g)) raw[m[2]].set(m[1], m[3].toLowerCase())
  return { raw, css }
}
