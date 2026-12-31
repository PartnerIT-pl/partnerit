// The window self-test's cluster case (job-iwj4.7), kept apart from selftest.ts, which only dispatches to it. Started with
// the stored login, free (no agent, no model call), against a real Kubernetes API server: the k3s container that
// tests/e2e-window.sh starts (and a second one that plays the same cluster after it was rebuilt). The test core has its own
// HOME with a kubeconfig of one context, and a `kubectl` that is a wrapper over `docker exec` (the script's own work; the
// wrapper logs every call). The page drives the screens of Systems the way a person does:
//   1. Opening Systems lists the context under "Not linked yet"; the page tells the script (signal "listed") that nothing
//      was contacted until then (the script compares the times of the wrapper's log and of the API server's own audit log).
//   2. A system is made through its form; the context is linked with the system and the part "Only these": an empty
//      namespace field is refused at the field first, nothing is recorded; then the record shows under the system.
//   3. "Check now" gives "usable" and a newer time of the check; "Collect now" gives a report whose commands are all reads,
//      and the document and the facts of the record name the collected cluster.
//   4. The context is named so that Production is suggested: the question on the record's page is answered with Confirm.
//   5. A held command: an agent (the stand-in of tests/window/stand-in, no model) sends `kubectl --context prod-eu delete
//      namespace shop` to the pre-tool hook; the approval panel names the cluster, its system and Production above the
//      command; the person refuses it.
//   6. The system is moved to the workspace "Client B"; an agent that works in "Client A" asks for a live check of the context: the
//      question comes before any call to the cluster, Refuse calls nothing, Allow (a second agent) checks it (job-8k2v).
//   7. The same context then points to a rebuilt cluster (the script switches the container behind the wrapper and the
//      kubeconfig on the signal "rebuild"): Check now makes the context "do not use", "Decide" opens the question, nothing is
//      chosen beforehand, submitting without an answer is refused, the answer "the same cluster" is stored.
//   8. The context is unlinked (it is listed under "Not linked yet" again) and the record is deleted by typing its name.
// The script then checks the cluster (the namespace is still there, no delete reached the API server), the audit log and that
// no token, key or certificate of the kubeconfig is in a file of the window's data directory. Everything the person does is a
// click or a typed field; only the held command comes from the agent's side.
import { invoke } from '@tauri-apps/api/core'
import { targets } from './targets'
import { targetsApi, type TargetRow } from './targets-api'
import { pressBeside, pressInRowMenu, pressTool } from './selftest-menu'
import { closeTab, type Tab } from './workspace'
import { approve } from './selftest-press'
import { scopeSteps, signal, textOf, visible, type ScopeKit } from './selftest-scope-kit'

/** What selftest.ts lends the case. */
export interface ClusterKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  tr: (key: string, named?: Record<string, unknown>) => string
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
  /** The agent case's work directory (`PARTNERIT_SELFTEST_AGENT_WORKDIR`); null while the core's services do not run. */
  workdir: () => Promise<string | null>
  /** "Start agent" through its form with the stand-in. */
  startAgent: (directory: string) => Promise<Tab>
  /** Waits until the agent's terminal runs and its launch is known to the page. */
  agentRunning: (tab: Tab) => Promise<unknown>
  type: (tab: Tab, text: string) => void
  lines: (tab: Tab) => string[]
  /** For the steps of an agent in a workspace. */
  scope: ScopeKit
}

// The names the script writes into the kubeconfig and the cluster (tests/e2e-window.sh, `cluster`).
const CONTEXT = 'prod-eu'
const SERVER = 'https://k3s.example.test:6443'
const SYSTEM = 'Selftest shop'
const PREFIX = 'stshop'
const NAMESPACE = 'shop'
const COMMAND = `kubectl --context ${CONTEXT} delete namespace ${NAMESPACE}`

const byId = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)
const shown = (el: Element | null | undefined): el is HTMLElement => !!el && (el as HTMLElement).getClientRects().length > 0
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** Sets a text field the way typing does, so the form's model sees it. */
function fill(testid: string, value: string): void {
  const el = byId(testid) as HTMLInputElement | null
  if (!el) throw new Error(`no field ${testid}`)
  el.value = value
  el.dispatchEvent(new Event('input', { bubbles: true }))
}

/** Chooses an option of a drop-down the way the person does. */
function choose(testid: string, value: string): void {
  const el = byId(testid) as HTMLSelectElement | null
  if (!el) throw new Error(`no drop-down ${testid}`)
  el.value = value
  el.dispatchEvent(new Event('change', { bubbles: true }))
}

/** The verb of a `kubectl` command line: the first word that is neither an option nor the value of one. */
function verbOf(command: string): string {
  const words = command.trim().split(/\s+/)
  const valued = new Set(['--context', '--kubeconfig', '-n', '--namespace', '--request-timeout', '-o', '--output', '--cluster', '--user', '-l', '--selector', '--field-selector', '--chunk-size', '--as'])
  for (let i = words[0] === 'kubectl' ? 1 : 0; i < words.length; i++) {
    const w = words[i]!
    if (valued.has(w)) i++
    else if (!w.startsWith('-')) return w
  }
  return ''
}
/** What a collection may run: it reads. `auth` is the question "who am I" and "what may I"; `config` only reads the file. */
const READS = new Set(['get', 'version', 'api-resources', 'api-versions', 'auth', 'config', 'cluster-info'])

export async function clusterCase(k: ClusterKit): Promise<void> {
  const { step, waitFor, waitForAsync, tr } = k
  const result: Record<string, unknown> = {}
  k.report.cluster = result
  let systemId = ''
  let recordId = ''

  const list = () => targetsApi.list(null, false)
  const only = async (): Promise<TargetRow> => {
    const view = await list()
    if (view.records.length !== 1) throw new Error(`the registry holds ${view.records.length} clusters or accounts: ${view.records.map((r) => r.label).join(', ')}`)
    return view.records[0]!
  }
  const way = () => document.querySelector<HTMLElement>('[data-testid=target-way]')
  const hasWay = (meaning: string) => (way()?.dataset.meaning === meaning ? way() : null)

  async function openSystems(): Promise<void> {
    if (!shown(byId('kb-view'))) pressTool('kb-entry')
    await waitFor('the Systems view', () => shown(byId('kb-view')), 10000)
  }
  async function closeSystems(): Promise<void> {
    if (!shown(byId('kb-view'))) return
    const title = byId('kb-detail-title') ?? byId('kb-filter')
    if (!title) throw new Error('the Systems view has nothing to send Escape to')
    title.focus()
    title.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    await waitFor('the view to close', () => !shown(byId('kb-view')), 5000)
  }
  /** The page of the record, from its system's page, as a person goes. */
  async function showRecord(): Promise<void> {
    await openSystems()
    if (byId('kb-detail')?.dataset.id === recordId) return
    if (byId('kb-detail')?.dataset.id !== systemId) (await waitFor('the system in the list', () => document.querySelector<HTMLElement>(`[data-testid=kb-system][data-id="${systemId}"]`), 10000)).click()
    await waitFor('the page of the system', () => byId('kb-detail')?.dataset.id === systemId, 10000)
    const link = await waitFor('the cluster in the system', () => document.querySelector<HTMLElement>(`[data-testid=kb-target][data-id="${recordId}"] [data-testid=kb-target-link]`), 10000)
    link.click()
    await waitFor('the page of the cluster', () => byId('kb-detail')?.dataset.id === recordId && byId('target-ways'), 10000)
  }
  /** Presses "Check now" and waits for the answer; returns the way as the page then shows it. */
  async function checkNow(): Promise<HTMLElement> {
    const button = await waitFor('the check button', () => byId('target-check'), 10000)
    await waitFor('no other contact to be running', () => !targets.contacting, 60000)
    button.click()
    // The press marks the record as being contacted at once, so an empty mark is the end of the check.
    await waitFor('the check to end', () => targets.contacting === null, 60000)
    return waitFor('the way', () => way(), 5000)
  }

  await step('the workspace opens from the stored login; the core has the kubeconfig of the test and no cluster is known yet', async () => {
    await k.workspaceOpens()
    await waitForAsync('the services', async () => (await k.workdir()) !== null, 45000)
    const view = await list()
    if (!view.kube) throw new Error('the core has no kubectl setup: the test core was not started with a home that has .kube/config')
    if (view.records.length) throw new Error(`the registry holds ${view.records.length} clusters before the case`)
    const free = view.contexts_free.map((c) => c.context)
    if (free.length !== 1 || free[0] !== CONTEXT) throw new Error(`the contexts of the kubeconfig are ${JSON.stringify(free)}, expected only ${CONTEXT}`)
    if (view.contexts_free[0]!.server !== SERVER) throw new Error(`the context's server is ${view.contexts_free[0]!.server}`)
    return `context ${CONTEXT} at ${SERVER}, file ${view.contexts_free[0]!.config}`
  })

  await step('Systems opens empty and offers to link; a system is made through its form', async () => {
    await openSystems()
    // Nothing is known yet, so the list does not exist: the empty page offers the link by itself.
    await waitFor('the empty page', () => byId('kb-none'), 10000)
    // The button comes when the core has looked for contexts, a moment after the page.
    await waitFor('the button that links a cluster, on the empty page', () => byId('kb-target-link'), 10000)
    document.querySelector<HTMLElement>('[data-testid=kb-system-add]')!.click()
    await waitFor('the form of a system', () => byId('system-form'), 5000)
    fill('system-form-name', SYSTEM)
    await sleep(50)
    fill('system-form-prefix', PREFIX)
    byId('system-form-save')!.click()
    await waitFor('the form to close', () => !byId('system-form'), 10000)
    const rows = await invoke<{ id: string; name: string; prefix: string }[]>('registry_systems_list')
    const row = rows.find((s) => s.name === SYSTEM)
    if (!row || row.prefix !== PREFIX) throw new Error(`the registry holds ${JSON.stringify(rows)}`)
    systemId = row.id
    return `system ${PREFIX}`
  })

  await step('Systems lists the context under "Not linked yet" and contacted nothing', async () => {
    await openSystems()
    const group = await waitFor('the group of what is not linked', () => byId('kb-free'), 10000).catch((e) => {
      throw new Error(`${e instanceof Error ? e.message : e}; the page's view: ${JSON.stringify(targets.view?.contexts_free ?? null)}, problem ${JSON.stringify(targets.problem)}, loading ${targets.loading}; the list shows "${byId('kb-list')?.textContent?.replace(/\s+/g, ' ').trim().slice(0, 200)}"`)
    })
    if (group.dataset.count !== '1') throw new Error(`the group counts ${group.dataset.count}`)
    const title = group.querySelector('#kb-free-title')?.textContent ?? ''
    if (!title.includes(tr('targets.free.title'))) throw new Error(`the group is titled "${title.trim()}"`)
    if (!title.includes('1')) throw new Error(`the group's count reads "${title.trim()}"`)
    // The script compares the time of this signal with the calls of the wrapper and with the API server's own log.
    await invoke('selftest_signal', { name: 'listed' })
    return `"${title.trim().replace(/\s+/g, ' ')}"`
  })

  await step('the context is linked with the system and the part "Only these": an empty namespace field is refused at the field first', async () => {
    const open = await waitFor('the link to the group', () => byId('kb-free-link'), 5000)
    open.click()
    const form = await waitFor('the dialog', () => byId('target-link'), 5000)
    const contact = byId('target-link-contact')?.textContent?.trim() ?? ''
    if (!contact) throw new Error('the dialog does not say that linking contacts the cluster')
    // The choice is a search field with a list: the context stands in it, and searching for it finds it.
    const what = byId('target-link-what') as HTMLInputElement
    if (what.value !== CONTEXT) throw new Error(`the field reads "${what.value}"`)
    fill('target-link-what', CONTEXT.slice(0, -1))
    const options = () => [...document.querySelectorAll<HTMLElement>('[data-testid=target-link-what-option]')]
    await waitFor('the context in the list', () => options().find((o) => o.querySelector('.pick-field-text')?.textContent?.trim() === CONTEXT), 3000).catch(() => {
      throw new Error(`the options are ${options().map((o) => o.textContent?.trim())}`)
    })
    options().find((o) => o.querySelector('.pick-field-text')?.textContent?.trim() === CONTEXT)!.click()
    await waitFor('the details of the choice', () => byId('target-link-details'), 3000)
    if (what.value !== CONTEXT) throw new Error(`after the choice the field reads "${what.value}"`)
    if (!byId('target-link-details')?.textContent?.includes(SERVER)) throw new Error(`the details read "${byId('target-link-details')?.textContent?.trim()}"`)
    choose('target-link-system', systemId)
    await waitFor('the choice of the part', () => shown(byId('scope-fields')), 3000)
    const part = byId('scope-part') as HTMLInputElement
    if (!part.checked) throw new Error('"Only these" is not the chosen part')
    // An empty field is not "everything": it is asked about, at the field.
    await approve(byId('target-link-ok'))
    const error = await waitFor('the error at the namespace field', () => byId('scope-namespaces-error'), 5000)
    const field = byId('scope-namespaces') as HTMLInputElement
    if (field.getAttribute('aria-invalid') !== 'true') throw new Error('the empty field is not marked invalid')
    if (!error.textContent?.trim()) throw new Error('the error at the field is empty')
    if ((await list()).records.length) throw new Error('a record was made with an empty part')
    if (!byId('target-link') || byId('target-link') !== form) throw new Error('the dialog closed')
    fill('scope-namespaces', NAMESPACE)
    await waitFor('the error to go', () => !byId('scope-namespaces-error'), 3000)
    await approve(byId('target-link-ok'))
    await waitFor('the dialog to close', () => !byId('target-link'), 60000)
    const row = await only()
    recordId = row.record_id
    const place = row.systems.find((p) => p.system.id === systemId)
    if (!place || place.whole || place.namespaces.join(',') !== NAMESPACE) throw new Error(`the placement is ${JSON.stringify(row.systems)}`)
    if (row.ways.length !== 1 || row.ways[0]!.context !== CONTEXT) throw new Error(`the ways are ${JSON.stringify(row.ways.map((w) => w.context))}`)
    result.record = recordId
    result.suggested = row.production
    return `record ${row.short_id} "${row.label}" in ${place.system.name}, namespaces ${place.namespaces.join(',')}; production ${row.production}`
  })

  await step('the record shows under its system, with its part, and no longer under "Not linked yet"', async () => {
    await waitFor('the page of the cluster after the link', () => byId('kb-detail')?.dataset.id === recordId, 10000)
    // From the page of the system, as a person goes: the list of its clusters.
    ;(await waitFor('the system in the list', () => document.querySelector<HTMLElement>(`[data-testid=kb-system][data-id="${systemId}"]`), 10000)).click()
    await waitFor('the page of the system', () => byId('kb-detail')?.dataset.id === systemId, 10000)
    const part = await waitFor('the clusters of the system', () => byId('kb-targets'), 10000)
    if (part.dataset.count !== '1') throw new Error(`the system lists ${part.dataset.count} clusters`)
    const row = await waitFor('the cluster in the system', () => document.querySelector<HTMLElement>(`[data-testid=kb-target][data-id="${recordId}"]`), 10000)
    if (row.dataset.kind !== 'cluster') throw new Error(`the row is of kind ${row.dataset.kind}`)
    const scope = row.querySelector('[data-testid=kb-target-scope]')?.textContent ?? ''
    if (!scope.includes(NAMESPACE)) throw new Error(`the part reads "${scope.trim()}"`)
    if (byId('kb-free')) throw new Error('the context is still listed as not linked')
    return `"${row.textContent?.trim().replace(/\s+/g, ' ')}"`
  })

  await step('Check now gives "usable" and a newer time of the check', async () => {
    await showRecord()
    const before = (await only()).ways[0]!.verified_at
    await sleep(1200)
    const el = await checkNow()
    const now = await waitForAsync('the new time of the check', async () => {
      const w = (await only()).ways[0]!
      return w.verified_at && w.verified_at !== before ? w : null
    }, 20000)
    if (now.meaning !== 'usable' || now.state !== 'ok') throw new Error(`the way is ${now.state} / ${now.meaning}`)
    const badge = el.querySelector('[data-testid=target-way-state]')?.textContent?.trim()
    if (badge !== tr('targets.way.state.usable')) throw new Error(`the badge reads "${badge}"`)
    if (el.dataset.meaning !== 'usable') throw new Error(`the row is ${el.dataset.meaning}`)
    return `${before} -> ${now.verified_at}; "${badge}"; identity ${now.identity ?? '-'}; client ${now.client_version ?? '-'}`
  })

  await step('Collect now gives a report whose commands are all reads, and the record describes the collected cluster', async () => {
    byId('target-collect')!.click()
    const collection = await waitFor('the report', () => (byId('target-collection')?.dataset.outcome ? byId('target-collection') : null), 120000)
    const outcome = collection.dataset.outcome
    if (outcome !== 'collected') throw new Error(`the collection came to "${outcome}": ${byId('target-report-outcome')?.textContent?.trim()}`)
    const commands = [...document.querySelectorAll('[data-testid=target-command]')].map((li) => li.querySelector('code')?.textContent?.trim() ?? '')
    if (!commands.length) throw new Error('the report lists no command')
    const writes = commands.filter((c) => !READS.has(verbOf(c)) || !c.startsWith('kubectl'))
    if (writes.length) throw new Error(`commands that are not reads: ${writes.join(' | ')}`)
    if (document.querySelector('[data-testid=target-command][data-outcome]:not([data-outcome=ok])')) throw new Error('a command of the collection did not end in ok')
    const collectors = [...document.querySelectorAll('[data-testid=target-report-collector]')].map((li) => `${(li as HTMLElement).dataset.collector}:${(li as HTMLElement).dataset.status}`)
    result.commands = commands
    result.collectors = collectors
    // What the collection learned reaches the file agents read and the facts of the record, and the page shows both.
    if (byId('kb-document-toggle')?.getAttribute('aria-expanded') !== 'true') (await waitFor('the part with the file', () => byId('kb-document-toggle'))).click()
    const doc = await waitForAsync('the document of the cluster', async () => {
      const d = await invoke<{ exists: boolean; text: string | null }>('kb_document', { kind: 'host', id: recordId })
      return d.exists && d.text && d.text.includes('k3s') ? d : null
    }, 20000)
    const shownText = await waitFor('the document in the page', () => {
      const t = byId('kb-document-text')?.textContent ?? ''
      return t.includes('k3s') ? t : null
    }, 10000)
    const facts = JSON.stringify(await invoke('kb_facts', { kind: 'host', id: recordId }))
    for (const key of ['k8s.version', 'k8s.distribution', `ns[${NAMESPACE}]`]) if (!facts.includes(key)) throw new Error(`the facts of the record lack ${key}`)
    if (!doc.text || !shownText) throw new Error('no document')
    const cluster = await waitFor('the group of the cluster in the page', () => byId('kb-facts-group-cluster'))
    if (cluster.dataset.open !== 'true') byId('kb-facts-group-cluster-toggle')!.click()
    for (const key of ['k8s.version', 'k8s.distribution']) await waitFor(`${key} in the page`, () => cluster.querySelector(`[data-testid=kb-collected-fact][data-key="${key}"]`)?.textContent?.includes('k3s') || null, 5000)
    await waitFor('the namespace in the page', () => [...cluster.querySelectorAll('[data-testid=kb-fact-table][data-family=ns] [data-testid=kb-fact-row] th')].some((th) => th.textContent?.trim() === NAMESPACE) || null, 5000)
    return `${commands.length} commands, all reads (${[...new Set(commands.map(verbOf))].join(', ')}); collectors ${collectors.join(', ')}`
  })

  await step('the name suggested Production: the question on the record\'s page is answered with Confirm', async () => {
    const question = await waitFor('the question about production', () => byId('target-production-suggested'), 10000)
    if ((await only()).counts_as_production) throw new Error('a suggestion already counts as production')
    ;(question.querySelector('[data-testid=target-production-confirm]') as HTMLElement).click()
    await waitFor('the question to go', () => !byId('target-production-suggested'), 10000)
    await waitFor('the mark on the page', () => byId('kb-production'), 10000)
    const row = await only()
    if (row.production !== 'confirmed' || !row.counts_as_production) throw new Error(`the mark is ${row.production}, counts ${row.counts_as_production}`)
    return `"${byId('kb-production')!.textContent?.trim()}"`
  })

  await step('an agent\'s destructive kubectl command is held: the panel names the cluster, its system and Production above the command; the person refuses it', async () => {
    await closeSystems()
    const base = await k.workdir()
    if (!base) throw new Error('PARTNERIT_SELFTEST_AGENT_WORKDIR is not set')
    const tab = await k.startAgent(`${base}/cluster`)
    await k.agentRunning(tab)
    await waitFor('the guarded state', () => document.querySelector<HTMLElement>(`[data-testid=panel-${tab.key}] [data-testid=agent-guard]`)?.dataset.guard === 'guarded', 45000)
    k.type(tab, `/run ${COMMAND}\r`)
    const hook = await waitFor('the pre-tool hook', () => k.lines(tab).find((l) => l.startsWith('PARTNERIT-HOOK: PreToolUse')), 45000)
    const approval = hook.trim().split('approval=')[1] ?? '-'
    if (!hook.includes('decision=deny') || approval === '-') throw new Error(`the hook says "${hook.trim()}"`)
    const count = await waitFor('the count on Approvals beside the menu', () => byId('bar-approvals-count'), 30000)
    if (count.textContent?.trim() !== '1') throw new Error(`the entry counts "${count.textContent?.trim()}"`)
    pressBeside('bar-approvals')
    const panel = await waitFor('the approval panel', () => {
      const p = byId('approvals-panel')
      return p && p.offsetParent !== null ? p : null
    })
    const holds = panel.querySelectorAll<HTMLElement>('[data-testid=hold]')
    if (holds.length !== 1) throw new Error(`${holds.length} holds in the panel`)
    const hold = holds[0]!
    const where = await waitFor('the cluster named in the hold', () => hold.querySelector<HTMLElement>('[data-testid=hold-cluster]'), 45000)
    const said = where.textContent?.replace(/\s+/g, ' ').trim() ?? ''
    if (!said.includes(CONTEXT)) throw new Error(`the hold names "${said}", not the cluster ${CONTEXT}`)
    if (!said.includes(SYSTEM)) throw new Error(`the hold names "${said}", not the system ${SYSTEM}`)
    if (where.dataset.known !== 'true') throw new Error('the cluster is shown as unknown')
    const production = where.querySelector('[data-testid=hold-production]')
    if (!production || production.textContent?.trim() !== tr('targets.production.badge')) throw new Error(`no "${tr('targets.production.badge')}" mark in "${said}"`)
    const command = hold.querySelector<HTMLElement>('[data-testid=hold-command]')
    if (command?.textContent?.trim() !== COMMAND) throw new Error(`the command reads "${command?.textContent?.trim()}"`)
    if (!(where.compareDocumentPosition(command) & Node.DOCUMENT_POSITION_FOLLOWING)) throw new Error('the cluster is not above the command')
    hold.querySelector<HTMLButtonElement>('[data-testid=hold-cancel]')!.click()
    await waitFor('the panel to be empty', () => byId('approvals-none') && !byId('approvals-count') && !byId('bar-approvals-count'), 15000)
    byId('approvals-close')?.click()
    await closeTab(tab.key)
    result.hold = said
    return `"${said}"; refused (${approval})`
  })

  await step('an agent of another workspace asks for a live check of the cluster: the question comes first, Refuse calls nothing, Allow checks it', async () => {
    const s = scopeSteps(k.scope)
    const base = await k.workdir()
    await s.openView('kb')
    visible('kb-back')?.click()
    ;(await waitFor('the way to the first workspace', () => visible('kb-workspaces'), 10000)).click()
    await waitFor('the form of the first workspace', () => byId('workspaces-dialog')?.dataset.step === 'form', 5000)
    const wa = await s.addWorkspace('Client A')
    const wb = await s.addWorkspace('Client B')
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
    await invoke('registry_system_workspace_set', { system: systemId, workspace: wb })
    await closeSystems()
    const ask = () => visible('connect-ask')
    const check = { verify: CONTEXT }

    const first = await s.startIn(wa, `${base}/cluster`)
    const listed = await s.agentCall(first, 'kb_targets', {})
    if (listed.is_error || listed.text.includes(SYSTEM) || listed.text.includes('Client B')) throw new Error(`the list of the agent: ${listed.text.slice(0, 400)}`)
    await signal('cluster-ws-before')
    const refused = s.agentCall(first, 'kb_targets', check, 120000)
    refused.catch(() => undefined)
    const q = await waitFor('the question', ask, 20000)
    if (q.dataset.protocol !== 'kubernetes') throw new Error(`the question is about ${q.dataset.protocol}`)
    const said = textOf(q)
    for (const w of ['Client A', 'Client B', SYSTEM]) if (!said.includes(w)) throw new Error(`the question does not name ${w}: "${said}"`)
    await sleep(3000)
    q.querySelector<HTMLElement>('[data-testid=connect-ask-refuse]')!.click()
    const no = await refused
    if (!no.is_error || !no.text.includes('outside_workspace') || no.text.includes(SYSTEM) || no.text.includes('Client B')) throw new Error(`the refused check answered: ${no.text.slice(0, 400)}`)
    await sleep(1000)
    await signal('cluster-ws-refused')
    await closeTab(first.key)

    const second = await s.startIn(wa, `${base}/cluster`)
    const allowed = s.agentCall(second, 'kb_targets', check, 120000)
    allowed.catch(() => undefined)
    await approve((await waitFor('the question of the second agent', ask, 20000)).querySelector<HTMLElement>('[data-testid=connect-ask-allow]'))
    const yes = await allowed
    if (yes.is_error || !yes.text.includes('checked')) throw new Error(`the allowed check answered: ${yes.text.slice(0, 400)}`)
    await signal('cluster-ws-allowed')
    const again = await s.agentCall(second, 'kb_targets', check, 60000)
    if (again.is_error || ask()) throw new Error('the second check asked again or failed')
    await closeTab(second.key)
    result.workspace_question = said
    return `"${said}"`
  })

  await step('the same context points to a rebuilt cluster: the question has no answer chosen, an empty one is refused, "the same cluster" is stored', async () => {
    await showRecord()
    const before = await only()
    // The script switches the container behind the wrapper and the kubeconfig now; a check sees it as soon as it has.
    await invoke('selftest_signal', { name: 'rebuild' })
    const stop = performance.now() + 90000
    while (!hasWay('do_not_use')) {
      if (performance.now() > stop) throw new Error(`the check never found the cluster rebuilt; the way is ${way()?.dataset.state}/${way()?.dataset.meaning}`)
      await checkNow()
      if (!hasWay('do_not_use')) await sleep(1500)
    }
    const el = way()!
    if (el.dataset.state !== 'ambiguous') throw new Error(`the way's state is ${el.dataset.state}`)
    if (!el.querySelector('[data-testid=target-way-hint]')?.textContent?.trim()) throw new Error('the way says nothing about what to do')
    el.querySelector<HTMLElement>('[data-testid=target-way-decide]')!.click()
    const dialog = await waitFor('the dialog', () => byId('target-link'), 5000)
    await approve(byId('target-link-ok'))
    await waitFor('the question', () => (byId('target-link')?.dataset.step === 'question' ? byId('target-link') : null), 60000)
    if (dialog.dataset.reason !== 'rebuilt') throw new Error(`the question's reason is ${dialog.dataset.reason}`)
    const radios = [...document.querySelectorAll<HTMLInputElement>('input[name=target-answer]')]
    if (radios.length < 2) throw new Error(`${radios.length} answers are offered`)
    if (radios.some((r) => r.checked)) throw new Error('an answer is chosen beforehand')
    if (!byId('target-question-evidence')?.textContent?.trim()) throw new Error('the question does not say what is the same and what differs')
    const records = (await list()).records.length
    await approve(byId('target-link-ok'))
    const error = await waitFor('the refusal of an empty answer', () => byId('target-question-error'), 5000)
    if (!error.textContent?.trim()) throw new Error('the refusal says nothing')
    if (byId('target-link')?.dataset.step !== 'question') throw new Error('the question closed without an answer')
    const middle = await only()
    if (middle.ways[0]!.meaning !== 'do_not_use' || (await list()).records.length !== records) throw new Error('something was recorded without an answer')
    if (radios.some((r) => r.checked)) throw new Error('submitting chose an answer')
    ;(byId('target-answer-same') as HTMLInputElement).click()
    await waitFor('the error to go', () => !byId('target-question-error'), 3000)
    await approve(byId('target-link-ok'))
    await waitFor('the dialog to close', () => !byId('target-link'), 60000)
    const after = await waitForAsync('the way to be usable again', async () => {
      const row = await only()
      return row.ways[0]?.meaning === 'usable' ? row : null
    }, 30000)
    if (after.record_id !== before.record_id) throw new Error('a new record was made')
    if (!after.systems.some((p) => p.system.id === systemId && p.namespaces.join(',') === NAMESPACE)) throw new Error('the placement is lost')
    await waitFor('the way usable in the page', () => hasWay('usable'), 10000)
    return `the same record ${after.short_id}; ${after.ways[0]!.state}`
  })

  await step('the context is unlinked and listed under "Not linked yet" again; the record is deleted by typing its name', async () => {
    pressInRowMenu(way(), 'target-way-unlink')
    await waitFor('the way to go', () => !way(), 10000)
    const view = await list()
    if (view.records.length !== 1 || view.records[0]!.ways.length) throw new Error('the record still has a way in')
    if (view.contexts_free.length !== 1 || view.contexts_free[0]!.context !== CONTEXT) throw new Error(`the contexts not linked are ${JSON.stringify(view.contexts_free.map((c) => c.context))}`)
    const menu = byId('kb-item-menu')?.parentElement
    pressInRowMenu(menu ?? null, 'target-delete-open')
    const dialog = await waitFor('the question before the deletion', () => byId('target-delete'), 5000)
    const name = (await targetsApi.deleteInfo(recordId)).confirm_name
    await waitFor('the field of the name', () => byId('target-delete-name'), 10000)
    if (!byId('target-delete-stays')?.textContent?.trim()) throw new Error('the dialog does not say that the cluster stays')
    await approve(byId('target-delete-ok'), true)
    await waitFor('the refusal without the name', () => byId('target-delete-name-error'), 5000)
    if ((await list()).records.length !== 1) throw new Error('the record was deleted without its name')
    fill('target-delete-name', name)
    await waitFor('the error to go', () => !byId('target-delete-name-error'), 3000)
    await approve(byId('target-delete-ok'))
    await waitFor('the dialog to close', () => !dialog.isConnected, 30000)
    await waitFor('the notification', () => byId('toast-target-deleted'), 10000)
    const after = await list()
    if (after.records.length) throw new Error('the record is still listed')
    if (after.contexts_free.length !== 1) throw new Error('the context is not listed as not linked')
    return `"${name}" deleted; the context is free again`
  })
}
