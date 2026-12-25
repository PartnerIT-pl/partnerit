#!/usr/bin/env node
// The notices of the JavaScript libraries that PartnerIT ships inside its bundles (job-x0e4).
//
// Two bundles carry libraries of others: the window's page (partnerit-app/ui, built by Vite) and the client bundle of the
// server's pages (partnerit-server, built by Nuxt). MIT, BSD and Apache-2.0 ask for the copyright notice and the licence text
// in every copy, so the texts are generated, never typed:
//
//   node scripts/third-party-js.mjs collect   builds both bundles and records which packages really reach them, that is
//                                             packages with at least one module left in a chunk after tree shaking
//                                             (packaging/third-party-js/bundled.json). Needs both node_modules and a build.
//   node scripts/third-party-js.mjs write     writes the notices from that record, the lock files (versions, licence
//                                             expressions) and the licence files of the installed packages: the section
//                                             "JavaScript libraries of the window" of THIRD_PARTY_NOTICES and the file
//                                             partnerit-server/THIRD_PARTY_NOTICES (the server image carries it).
//   node scripts/third-party-js.mjs check     fails when the notices or the record are out of date. Without a build it
//                                             compares the record with the lock files and package.json, and the notices with
//                                             what `write` would write (the texts too when node_modules is installed, the
//                                             list of packages otherwise).
//   node scripts/third-party-js.mjs check --rebuild   the same, after running `collect` into a scratch record: the
//                                             thorough check for a machine that has both node_modules.
//
// Why the record exists: which packages reach a bundle is known only after a build, and a build takes minutes and needs
// every dependency; the lock files change when a version does. The quick check catches a changed version or a new direct
// dependency, `--rebuild` catches a changed import.
import { createRequire } from 'node:module'
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BUNDLES = {
  window: { dir: join(ROOT, 'partnerit-app', 'ui'), title: 'the window of partnerit-app' },
  server: { dir: join(ROOT, 'partnerit-server'), title: 'the pages of partnerit-server' },
}
const RECORD = join(ROOT, 'packaging', 'third-party-js', 'bundled.json')
const NOTICES = join(ROOT, 'THIRD_PARTY_NOTICES')
const SERVER_NOTICES = join(BUNDLES.server.dir, 'THIRD_PARTY_NOTICES')
const BEGIN = '==== JavaScript libraries of the window: begin (written by scripts/third-party-js.mjs, do not edit by hand) ===='
const END = '==== JavaScript libraries of the window: end ===='

function die(message) {
  console.error(`third-party-js: ${message}`)
  process.exit(1)
}

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'))

/** The package a module of a bundle belongs to: the last `node_modules/<name>` of its path, or null for our own code. */
export function packageOf(moduleId) {
  const id = moduleId.split('?')[0].split(sep).join('/')
  const at = id.lastIndexOf('/node_modules/')
  if (at < 0) return null
  const parts = id.slice(at + '/node_modules/'.length).split('/')
  const name = parts[0].startsWith('@') ? parts.slice(0, 2).join('/') : parts[0]
  return { name, dir: id.slice(0, at + '/node_modules/'.length) + name }
}

/** Version of an installed package: its own package.json, read next to the module that reached the bundle. */
function installedVersion(dir) {
  const file = join(dir, 'package.json')
  return existsSync(file) ? readJson(file).version : null
}

// ---------------------------------------------------------------- collect

/** A Rollup plugin that records the packages with a module left in a chunk (renderedLength > 0). */
function collector(found) {
  return {
    name: 'partnerit:third-party-js',
    generateBundle(_options, bundle) {
      for (const chunk of Object.values(bundle)) {
        if (chunk.type !== 'chunk') continue
        for (const [id, info] of Object.entries(chunk.modules)) {
          if (!info.renderedLength) continue
          const pkg = packageOf(id)
          if (!pkg) continue
          const version = installedVersion(pkg.dir)
          if (version) found.add(`${pkg.name}@${version}`)
        }
      }
    },
  }
}

async function collectWindow(scratch) {
  const requireFromUi = createRequire(join(BUNDLES.window.dir, 'package.json'))
  const { build } = await import(pathToFileURL(requireFromUi.resolve('vite')).href)
  const found = new Set()
  await build({ root: BUNDLES.window.dir, logLevel: 'warn', plugins: [collector(found)], build: { outDir: join(scratch, 'window'), emptyOutDir: true, write: false } })
  return found
}

async function collectServer(scratch) {
  const requireFromServer = createRequire(join(BUNDLES.server.dir, 'package.json'))
  const kit = await import(pathToFileURL(requireFromServer.resolve('@nuxt/kit')).href)
  const found = new Set()
  const nuxt = await kit.loadNuxt({
    cwd: BUNDLES.server.dir,
    overrides: {
      buildDir: join(scratch, 'server-nuxt'),
      nitro: { output: { dir: join(scratch, 'server-output') } },
      hooks: {
        'vite:extendConfig'(config, { isClient }) {
          if (isClient) (config.plugins ||= []).push(collector(found))
        },
      },
    },
  })
  try {
    await kit.buildNuxt(nuxt)
  } finally {
    await nuxt.close()
  }
  return found
}

/** The direct dependencies of a bundle's package.json that left nothing in the bundle (tools of the server, for example). */
function unreached(name, reached) {
  const direct = Object.keys(readJson(join(BUNDLES[name].dir, 'package.json')).dependencies ?? {})
  const names = new Set(reached.map((entry) => entry.slice(0, entry.lastIndexOf('@'))))
  return direct.filter((d) => !names.has(d)).sort()
}

async function collect(target) {
  const scratch = mkdtempSync(join(tmpdir(), 'partnerit-third-party-js-'))
  try {
    const record = {
      note: 'Written by scripts/third-party-js.mjs collect: the packages with a module in a built chunk, and the direct dependencies that left none.',
    }
    for (const [name, collectBundle] of [['window', collectWindow], ['server', collectServer]]) {
      const reached = [...(await collectBundle(scratch))].sort()
      record[name] = { reached, notReached: unreached(name, reached) }
    }
    writeFileSync(target, JSON.stringify(record, null, 2) + '\n')
    console.log(`recorded ${record.window.reached.length} packages of the window and ${record.server.reached.length} of the server in ${target.replace(ROOT + sep, '')}`)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------- write

function lockEntry(name, packageName, version) {
  const lock = readJson(join(BUNDLES[name].dir, 'package-lock.json'))
  const candidates = Object.entries(lock.packages).filter(([path, p]) => path === `node_modules/${packageName}` || path.endsWith(`/node_modules/${packageName}`))
  return candidates.map(([, p]) => p).find((p) => p.version === version)
}

const LICENCE_FILE = /^(licen[sc]e|licen[sc]es|copying|notice)([-_.].*)?$/i
// An SPDX file (LICENSE.spdx) describes the package: it is metadata, not the licence text that the licence asks to be kept.
const NOT_A_TEXT = /\.spdx$/i
// Licence texts that a package does not carry, written down once for an exact version (the licence file of the package's
// repository, with the copyright line of its metadata). Another version has no supplement, so it is reported until someone
// reads its licence again. The file is named <package with "/" as "__">@<version>.txt.
const SUPPLEMENTS = join(ROOT, 'packaging', 'third-party-js', 'licence-supplements')

function supplementText(packageName, version) {
  const file = join(SUPPLEMENTS, `${packageName.replace(/\//g, '__')}@${version}.txt`)
  return existsSync(file) ? [readFileSync(file, 'utf8').replace(/\r\n?/g, '\n').replace(/[ \t]+$/gm, '').trim()] : []
}

function licenceTexts(name, packageName, version) {
  const dir = join(BUNDLES[name].dir, 'node_modules', packageName)
  if (!existsSync(dir)) return null
  const files = readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile() && LICENCE_FILE.test(e.name) && !NOT_A_TEXT.test(e.name)).map((e) => e.name).sort()
  const texts = files.map((f) => readFileSync(join(dir, f), 'utf8').replace(/\r\n?/g, '\n').replace(/[ \t]+$/gm, '').trim()).filter(Boolean)
  return texts.length ? texts : supplementText(packageName, version)
}

/** The packages of one bundle with their version, licence expression and, when node_modules is installed, texts. */
function describePackages(name, reached) {
  const problems = []
  const rows = reached.map((entry) => {
    const at = entry.lastIndexOf('@')
    const packageName = entry.slice(0, at)
    const version = entry.slice(at + 1)
    const locked = lockEntry(name, packageName, version)
    if (!locked) problems.push(`${entry}: not in ${name === 'window' ? 'partnerit-app/ui' : 'partnerit-server'}/package-lock.json (run: node scripts/third-party-js.mjs collect)`)
    const licence = locked?.license
    if (locked && !licence) problems.push(`${entry}: the lock file names no licence`)
    return { name: packageName, version, licence: licence ?? '?', homepage: locked?.homepage, texts: licenceTexts(name, packageName, version) }
  })
  return { rows: rows.sort((a, b) => a.name.localeCompare(b.name)), problems }
}

function render(name, reached, intro) {
  const { rows, problems } = describePackages(name, reached)
  const out = [intro, '']
  const width = Math.max(...rows.map((r) => r.name.length)) + 2
  for (const r of rows) out.push(`  ${r.name.padEnd(width)}${r.version.padEnd(10)}${r.licence}`)
  const withTexts = rows.every((r) => r.texts)
  if (!withTexts) return { text: out.join('\n'), problems, complete: false, rows }
  // Packages with the same text share one block: the Vue packages carry one licence in dozens of copies.
  const groups = new Map()
  for (const r of rows) {
    if (r.texts.length === 0) problems.push(`${r.name}@${r.version}: the package has no licence file`)
    const key = r.texts.join('\n\n----\n\n')
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(r)
  }
  for (const [text, members] of groups) {
    out.push('', `-------- ${members.map((r) => `${r.name} ${r.version}`).join(', ')} --------`, '', text)
  }
  return { text: out.join('\n'), problems, complete: true, rows }
}

const WINDOW_INTRO = [
  'JavaScript libraries of the window',
  '----------------------------------',
  'The page of the window of partnerit-app (partnerit-app/ui) contains the libraries below, built into its bundle: the ones whose',
  'code is left in the page after the build, with the versions of its lock file. Each keeps its own copyright and licence; the',
  'licence texts follow the list.',
  'The list and the texts are written by scripts/third-party-js.mjs from the lock file and the packages themselves.',
].join('\n')

const SERVER_INTRO = [
  'Third-party notices of the PartnerIT server',
  '',
  'PartnerIT is free software under the GNU Affero General Public License, version 3 (the file LICENSE of the source code,',
  'https://github.com/PartnerIT-pl/partnerit). The JavaScript of the server\'s pages, which the browser downloads, contains the',
  'libraries below, built into its bundle: the ones whose code is left in the client bundle after the build, with the versions of',
  'the lock file. Each keeps its own copyright and licence; the licence texts follow the list.',
  'The list and the texts are written by scripts/third-party-js.mjs from the lock file and the packages themselves.',
].join('\n')

function sectionOf(text) {
  return `${BEGIN}\n\n${text}\n\n${END}`
}

function splice(notices, section) {
  const a = notices.indexOf(BEGIN)
  const b = notices.indexOf(END)
  if (a < 0 || b < a) die(`THIRD_PARTY_NOTICES has no generated section (the lines "${BEGIN}" and "${END}")`)
  return notices.slice(0, a) + section + notices.slice(b + END.length)
}

function wanted(record) {
  const window = render('window', record.window.reached, WINDOW_INTRO)
  const server = render('server', record.server.reached, SERVER_INTRO)
  return { window, server }
}

function write() {
  const record = readJson(RECORD)
  const { window, server } = wanted(record)
  const problems = [...window.problems, ...server.problems]
  if (!window.complete || !server.complete) problems.push('node_modules of partnerit-app/ui and partnerit-server must be installed: the licence texts are read from the packages')
  if (problems.length) die(`cannot write the notices:\n  ${problems.join('\n  ')}`)
  writeFileSync(NOTICES, splice(readFileSync(NOTICES, 'utf8'), sectionOf(window.text)))
  writeFileSync(SERVER_NOTICES, server.text + '\n')
  console.log(`wrote the libraries of the window (${window.rows.length}) into THIRD_PARTY_NOTICES and the server's notices (${server.rows.length}) into partnerit-server/THIRD_PARTY_NOTICES`)
}

// ---------------------------------------------------------------- check

/** Where the list of a bundle's notices names a package: a line "  <name>  <version>  <licence>". */
const listsPackage = (text, row) => new RegExp(`^ +${row.name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')} +${row.version.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')} `, 'm').test(text)

/** What the quick check can see without a build: versions in the lock files, new direct dependencies, the notices' lists. */
function check() {
  if (!existsSync(RECORD)) die(`${RECORD.replace(ROOT + sep, '')} is missing: run node scripts/third-party-js.mjs collect`)
  const record = readJson(RECORD)
  const problems = []
  for (const name of ['window', 'server']) {
    const direct = Object.keys(readJson(join(BUNDLES[name].dir, 'package.json')).dependencies ?? {})
    const known = new Set([...record[name].reached.map((e) => e.slice(0, e.lastIndexOf('@'))), ...record[name].notReached])
    for (const d of direct) if (!known.has(d)) problems.push(`${name}: the dependency ${d} is new to the record (run node scripts/third-party-js.mjs collect, then write)`)
    for (const entry of record[name].reached) {
      const at = entry.lastIndexOf('@')
      if (!lockEntry(name, entry.slice(0, at), entry.slice(at + 1))) problems.push(`${name}: ${entry} is not the version of the lock file any more (run node scripts/third-party-js.mjs collect, then write)`)
    }
  }
  if (problems.length) return problems
  const { window, server } = wanted(record)
  problems.push(...window.problems, ...server.problems)
  const notices = readFileSync(NOTICES, 'utf8')
  const a = notices.indexOf(BEGIN)
  const b = notices.indexOf(END)
  if (a < 0 || b < a) problems.push('THIRD_PARTY_NOTICES has no generated section of JavaScript libraries')
  else {
    const have = notices.slice(a, b + END.length)
    // The texts are compared when node_modules is installed; without it, the list of packages and versions.
    const same = window.complete ? have === sectionOf(window.text) : window.rows.every((r) => listsPackage(have, r))
    if (!same) problems.push('THIRD_PARTY_NOTICES is out of date: run node scripts/third-party-js.mjs write')
  }
  if (!existsSync(SERVER_NOTICES)) problems.push('partnerit-server/THIRD_PARTY_NOTICES is missing: run node scripts/third-party-js.mjs write')
  else {
    const have = readFileSync(SERVER_NOTICES, 'utf8')
    const same = server.complete ? have === server.text + '\n' : server.rows.every((r) => listsPackage(have, r))
    if (!same) problems.push('partnerit-server/THIRD_PARTY_NOTICES is out of date: run node scripts/third-party-js.mjs write')
  }
  return problems
}

async function checkMain(rebuild) {
  const problems = check()
  if (rebuild) {
    const scratch = mkdtempSync(join(tmpdir(), 'partnerit-third-party-js-record-'))
    try {
      const file = join(scratch, 'bundled.json')
      await collect(file)
      const fresh = readJson(file)
      const have = readJson(RECORD)
      for (const name of ['window', 'server']) {
        for (const key of ['reached', 'notReached']) {
          if (JSON.stringify(fresh[name][key]) !== JSON.stringify(have[name][key])) {
            const a = new Set(have[name][key])
            const b = new Set(fresh[name][key])
            const added = [...b].filter((x) => !a.has(x))
            const gone = [...a].filter((x) => !b.has(x))
            problems.push(`${name} ${key} differs from the build: added ${JSON.stringify(added)}, gone ${JSON.stringify(gone)} (run node scripts/third-party-js.mjs collect, then write)`)
          }
        }
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  }
  if (problems.length) {
    console.error('third-party-js: the notices of the JavaScript libraries are out of date:')
    for (const p of problems) console.error(`  - ${p}`)
    process.exit(1)
  }
  console.log('the notices of the JavaScript libraries are up to date')
}

if (import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const [command, ...rest] = process.argv.slice(2)
  if (command === 'collect') await collect(RECORD)
  else if (command === 'write') write()
  else if (command === 'check') await checkMain(rest.includes('--rebuild'))
  else die('usage: node scripts/third-party-js.mjs collect | write | check [--rebuild]')
}
