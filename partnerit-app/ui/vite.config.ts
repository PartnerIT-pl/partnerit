import { defineConfig, type Plugin } from 'vite'
import vue from '@vitejs/plugin-vue'
import tauriConf from '../src-tauri/tauri.conf.json'

/*
 * The window's Content-Security-Policy (src-tauri/tauri.conf.json) has `style-src-attr 'none'`: a `style` attribute
 * written as markup or with `setAttribute('style', …)` is blocked, while styles set from our own script through the
 * CSSOM (`el.style.x = …`, `el.style.setProperty`, `el.style.cssText`, Vue's `:style`) are not. The two plugins below
 * keep the page on the allowed side; scripts/check-csp-bundle.mjs checks the built bundle, and the preview
 * (scripts/preview-shots.mjs) runs under the same style policy and fails on any violation.
 */

/*
 * @xterm/xterm 6's DOM renderer paints a cell with a 24-bit colour (SGR 38;2 / 48;2), and a cell recoloured for
 * `minimumContrastRatio`, by appending to the span's `style` attribute in `DomRendererRowFactory._addStyle`. Under the
 * window's policy every such call was blocked (the agent CLIs print true colours, so a run of one logged tens of
 * thousands of violations and lost its colours). The rewrite appends the same declaration through the CSSOM instead.
 * If an xterm update changes that method, the build stops here rather than ship the blocked call again.
 */
const ADD_STYLE =
  /_addStyle\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*\{\s*\1\.setAttribute\(\s*(["'`])style\3\s*,\s*`\$\{\s*\1\.getAttribute\(\s*(["'`])style\4\s*\)\s*\|\|\s*(?:""|''|``)\s*\}\$\{\s*\2\s*\};`\s*\)\s*;?\s*\}/
function xtermWithoutStyleAttributes(): Plugin {
  return {
    name: 'partnerit:xterm-without-style-attributes',
    enforce: 'pre',
    transform(code, id) {
      if (!/[\\/]@xterm[\\/]xterm[\\/]lib[\\/]xterm\.m?js|[\\/]\.vite[\\/]deps[\\/]@xterm_xterm\.js/.test(id.split('?')[0])) return null
      if (!ADD_STYLE.test(code)) {
        if (!/setAttribute\(\s*["'`]style["'`]/.test(code)) return null
        this.error(`${id}: xterm sets a style attribute in a form this rewrite does not know; the window's CSP blocks it (vite.config.ts)`)
      }
      return { code: code.replace(ADD_STYLE, (_m, el, decl) => `_addStyle(${el},${decl}){${el}.style.cssText+=${decl}+";"}`), map: null }
    },
  }
}

/** The development server's pages (the preview, `npm run dev`) get the window's style directives as a header. */
function windowStylePolicy(): Plugin {
  const csp = tauriConf.app.security.csp as Record<string, string>
  const policy = ['style-src', 'style-src-attr'].map((d) => `${d} ${csp[d]}`).join('; ')
  return {
    name: 'partnerit:window-style-policy',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        // Typed loosely: the project has no Node type definitions, which `url` comes from.
        const path = String((req as { url?: string }).url ?? '').split('?')[0]
        if (path === '/' || path.endsWith('.html')) res.setHeader('Content-Security-Policy', policy)
        next()
      })
    },
  }
}

export default defineConfig({
  plugins: [xtermWithoutStyleAttributes(), windowStylePolicy(), vue()],
  clearScreen: false,
  server: { port: 5173, strictPort: true },
})
