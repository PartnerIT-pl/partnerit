// Fails when the production build in dist/ writes a `style` attribute, which the window's Content-Security-Policy
// forbids (`style-src-attr 'none'` in src-tauri/tauri.conf.json): a `setAttribute('style', …)` call, or markup with a
// `style="…"` attribute in the HTML or in a string the code inserts as HTML (Vue's static content, `innerHTML`).
// Styles set through the CSSOM (`el.style.x`, `setProperty`, `cssText`, Vue's `:style`) are allowed and not matched.
// Run after `vite build` (`npm run build` does). The preview checks (scripts/preview-shots.mjs) catch the dynamic cases
// this text search cannot see.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// fileURLToPath, not URL.pathname: on Windows the pathname is /C:/..., which node reads as C:\C:\... (job-hfs.10).
const dist = fileURLToPath(new URL('../dist/', import.meta.url))
const conf = JSON.parse(readFileSync(new URL('../../src-tauri/tauri.conf.json', import.meta.url), 'utf8'))
const attr = conf.app?.security?.csp?.['style-src-attr']
if (attr !== "'none'") {
  console.log(`csp-bundle: skipped, the window's policy allows style attributes (style-src-attr ${attr ?? 'unset'})`)
  process.exit(0)
}

const PATTERNS = [
  ['setAttribute("style", …)', /\.setAttribute\(\s*["'`]style["'`]/g],
  ['a style="…" attribute in markup', /<[a-zA-Z][\w-]*\s[^<>]*?\bstyle\s*=\s*\\?["'`]/g],
]
const files = []
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else if (/\.(m?js|html)$/.test(name)) files.push(p)
  }
}
walk(dist)
const found = []
for (const f of files) {
  const text = readFileSync(f, 'utf8')
  for (const [what, re] of PATTERNS) {
    for (const m of text.matchAll(re)) {
      const line = text.slice(0, m.index).split('\n').length
      const around = text.slice(Math.max(0, m.index - 60), m.index + 80).replace(/\s+/g, ' ')
      found.push(`${f.slice(dist.length)}:${line}: ${what}: …${around}…`)
    }
  }
}
if (found.length) {
  console.error(`The build writes style attributes, which the window's CSP blocks (style-src-attr 'none'):\n${found.join('\n')}`)
  process.exit(1)
}
console.log(`csp-bundle OK: ${files.length} file(s) in dist/ write no style attribute`)
