// The pages' components without Nuxt, for unit checks: each .vue file is compiled as the build does it, and the names Nuxt
// imports by itself (Vue's functions, app/utils, the components) are given as globals. `render` draws one component to HTML with the
// real catalogues; `setupOf` runs a component's script alone and gives back what its template would see.
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import * as vue from 'vue'
import { compileScript, parse } from 'vue/compiler-sfc'
import { renderToString } from 'vue/server-renderer'
import { createI18n } from 'vue-i18n'

const APP = fileURLToPath(new URL('../../app/', import.meta.url))
const out = mkdtempSync(join(tmpdir(), 'partnerit-pages-'))
process.on('exit', () => rmSync(out, { recursive: true, force: true }))

const read = (language: string) => JSON.parse(readFileSync(join(APP, `../i18n/locales/${language}.json`), 'utf8'))
export const messages = { en: read('en'), pl: read('pl') }

const globals = globalThis as Record<string, any>
Object.assign(globals, vue)
const utils: Record<string, unknown> = {}
for (const file of readdirSync(join(APP, 'utils'))) Object.assign(utils, await import(pathToFileURL(join(APP, 'utils', file)).href))
Object.assign(globals, utils)

/** Gives the page's code a stand-in for a name Nuxt would import. */
export const provide = (names: Record<string, unknown>) => Object.assign(globals, names)

let count = 0
async function load(file: string, inline: boolean) {
  const { descriptor } = parse(readFileSync(join(APP, file), 'utf8'), { filename: join(APP, file) })
  const { content } = compileScript(descriptor, { id: 'unit', inlineTemplate: inline })
  const code = ts
    .transpileModule(content.replaceAll('import.meta.client', 'true'), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } })
    .outputText.replace(/from (['"])([a-z@][^'"]*)\1/g, (_, _q, name) => `from '${import.meta.resolve(name)}'`)
    .replace(/from (['"])~\/([^'"]+)\1/g, (_, _q, path) => `from '${pathToFileURL(join(APP, path)).href}.ts'`)
  const target = join(out, `${++count}-${basename(file).replace(/\W/g, '_')}.mjs`)
  writeFileSync(target, code)
  return (await import(pathToFileURL(target).href)).default
}

const components: Record<string, any> = {}
for (const file of readdirSync(join(APP, 'components'))) components[basename(file, '.vue')] = await load(`components/${file}`, true)
const NuxtLink = { props: ['to'], template: '', render(this: any) { return vue.h('a', this.$slots.default?.()) } }

/** The HTML of a component (`JsonBlock`) or of a page (`pages/login.vue`), without the comments that Vue leaves between parts. `stubs` stand in for components it uses. */
export async function render(name: string, props: Record<string, unknown> = {}, locale: 'en' | 'pl' = 'en', stubs: Record<string, any> = {}): Promise<string> {
  const i18n = createI18n({ legacy: false, locale, messages, missingWarn: false, fallbackWarn: false })
  provide({ useI18n: () => i18n.global })
  const root = name.endsWith('.vue') ? await load(name, true) : components[name]
  // The page's `await` in its setup needs a Suspense around it, as Nuxt gives it.
  const app = vue.createSSRApp({ render: () => vue.h(vue.Suspense, null, { default: () => vue.h(root, props) }) })
  app.use(i18n)
  // A template that names a function of app/utils finds it here; the build would import it.
  Object.assign(app.config.globalProperties, utils)
  app.component('NuxtLink', NuxtLink)
  for (const [key, component] of Object.entries({ ...components, ...stubs })) app.component(key, component)
  return (await renderToString(app)).replace(/<!--.*?-->/g, '')
}

/** What a reader sees of the HTML: the text without the tags. */
export const textOf = (html: string) =>
  html.replace(/<[^>]*>/g, '').replace(/&(lt|gt|quot|#39|amp);/g, (_, c: string) => ({ lt: '<', gt: '>', quot: '"', '#39': "'", amp: '&' })[c]!)

/** The bindings of a component's script, for calling what its template calls. */
export async function setupOf(file: string): Promise<Record<string, any>> {
  const component = await load(file, false)
  let bindings: Record<string, any> = {}
  // Inside a component, because an `await` of the script gives the current one back to Vue.
  const host = { async setup() { bindings = await component.setup({}, { expose() {}, emit() {}, attrs: {}, slots: {} }); return () => null } }
  await renderToString(vue.createSSRApp({ render: () => vue.h(vue.Suspense, null, { default: () => vue.h(host) }) }))
  return bindings
}
