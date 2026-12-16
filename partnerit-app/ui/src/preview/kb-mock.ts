// PREVIEW-ONLY: the commands of the registry of systems and of the knowledge base, answered with fake data
// (kb-fixtures.ts), and the scenario that shows the Systems view and the question "which system is this host?".
//
// Query parameters (with the others of preview/main.ts):
//   view=kb               the Systems view
//   kb=empty|fail|error   a new installation (nothing); the registry cannot be read; the knowledge base cannot be read
//   kbsel=shop|web01|db01|mail01|bare|web02|web04   the item shown (default: the first system); web02 and web04 are clones
//   kbtab=document|facts|notes|collection     the tab of the detail
//   kbjump=1              with kbtab=facts: "Show the collected fact" of the first conflict pressed
//   kbfacts=error         the facts cannot be read
//   kbplain=1             the document as plain text
//   kbchange=1            a collector switched off and not saved; kbsave=error: saving it is refused
//   host=known|unknown|offline   a connect recorded mail01 and the server answered so (in the standalone mode the
//                         window sends not_known_now); a notification says so
//   kbadded=1             agents added the system Intranet and its host intra01, which nobody has connected to (kbsel=intra01);
//                         without view=kb the notification says so
//   hostdialog=1          the question opened from the notification
//   kbadd=1               with kbsel=web01: "Add to a system" pressed (the question for a host that has systems)
//   kbout=1               with kbsel=web01: taken out of its first system (Shop)
//   kbchoose=1            with a host without a system (kbsel=web04, a clone): "Choose a system" pressed
//   hostpick=new|attach0|attach1|existing  an option chosen; hostsubmit=1 sends the form
//   hosterr=prefix|offline   naming is refused (the prefix is taken) or the attach finds the server offline
//   kbdelete=open|typed|wrong|done|missing|busy   with a system shown (kbsel=shop): "Delete system…" pressed; the
//                         name typed; a wrong name typed and Delete pressed; the system deleted; deleted elsewhere
//                         meanwhile; an issue command of the core runs on the system's issue database
//   report=plain|secrets  with host=known: the first candidate attached and its report shown (with secrets: the
//                         imported description held secrets, and some fields differ)
import { emit } from './emit'
import { nextTick } from 'vue'
import type { HostRow, SystemRow, SystemSwitches } from '../kb-api'
import { kb, selectTarget, type KbTab } from '../kb'
import { showView } from '../panels'
import * as K from './kb-fixtures'

export function kbPreview(q: URLSearchParams, standalone: boolean) {
  const mode = q.get('kb')
  let systems: Omit<SystemRow, 'hosts'>[] = mode === 'empty' ? [] : structuredClone(K.systems)
  let hosts: HostRow[] = mode === 'empty' ? [] : structuredClone(K.hosts)
  const switches = new Map<string, { disabled: string[]; off: boolean }>([
    [`system:${K.SHOP}`, { disabled: ['linux.updates'], off: false }],
    [`system:${K.BILLING}`, { disabled: ['linux.updates', 'linux.accounts'], off: false }],
    [`host:${K.WEB01}`, { disabled: ['linux.packages'], off: false }],
  ])
  if (q.get('kbadded') === '1') {
    systems = [...systems, K.addedSystem]
    hosts = [...hosts, K.addedHost]
  }
  const hostState = q.get('host')
  let created = 0

  /** A host is listed under each of its systems, newest first as the application lists them. */
  const listed = (): SystemRow[] => systems.map((s) => ({ ...s, hosts: hosts.filter((h) => h.system_ids.includes(s.id)) }))
  const unassigned = () => hosts.filter((h) => !h.system_ids.length)
  const findHost = (id: string) => hosts.find((h) => h.host_id === id)
  const fail = (code: string, data?: Record<string, unknown>) => {
    throw { code, data }
  }
  const documents = { system: null, host: null, error: null }

  /** Adds (`on`) or removes one placement; the host's other systems stay. */
  function place(hostId: string, systemId: string, on: boolean) {
    const h = findHost(hostId) ?? fail('registry_unknown_host')!
    const ids = on ? (h.system_ids.includes(systemId) ? h.system_ids : [...h.system_ids, systemId]) : h.system_ids.filter((x) => x !== systemId)
    const moved = { ...h, system_ids: ids }
    hosts = hosts.map((x) => (x.host_id === hostId ? moved : x))
    void emit('kb_changed', { revision: Date.now(), kb_seq: 1, documents: [], notes: [], facts: true, settings: false })
    const sys = systems.find((s) => s.id === systemId)
    return { system: sys ? { id: sys.id, name: sys.name, prefix: sys.prefix, area: sys.area, created_at: sys.created_at, created_by: sys.created_by } : null, host: moved, documents }
  }

  function subject(kind: string, id: string): { name: string; bySystem: SystemSwitches[]; host?: HostRow } {
    if (kind === 'system') {
      const s = systems.find((x) => x.id === id) ?? fail('kb_unknown_system')!
      return { name: s.name, bySystem: [] }
    }
    const h = findHost(id) ?? fail('kb_unknown_host')!
    const bySystem = h.system_ids.map((sid) => {
      const sw = switches.get(`system:${sid}`) ?? { disabled: [], off: false }
      return { id: sid, name: systems.find((s) => s.id === sid)?.name ?? sid.slice(0, 8), disabled: sw.disabled, collection_disabled: sw.off }
    })
    return { name: h.machine_name ?? h.short_id, bySystem, host: h }
  }

  /** Answers a command of these two areas; `undefined` for any other command. */
  function handle(cmd: string, args: Record<string, unknown>): { value: unknown } | undefined {
    switch (cmd) {
      case 'registry_systems_list':
        if (mode === 'fail') fail('registry_unavailable', { detail: 'the registry of hosts and systems is not open' })
        return { value: listed().sort((a, b) => a.name.localeCompare(b.name)) }
      case 'registry_hosts_unassigned':
        if (mode === 'fail') fail('registry_unavailable')
        return { value: unassigned() }
      case 'registry_lookup_host':
        if (standalone) fail('registry_unavailable')
        if (args.hostId === K.WEB01) return { value: K.observedWeb() }
        return { value: K.observed(hostState ?? 'unknown', String(args.hostId)) }
      case 'registry_attach_host': {
        if (q.get('hosterr') === 'offline') fail('registry_offline', { detail: 'the server cannot be reached' })
        const cand = K.observed('known').lookup
        const picked = cand.state === 'known' ? cand.systems.find((s) => s.system_id === args.systemId) : undefined
        const name = picked?.name ?? 'Mail'
        if (!systems.some((s) => s.id === args.systemId)) systems = [...systems, { id: String(args.systemId), name, prefix: 'mail', area: 'office', created_at: new Date().toISOString(), created_by: 'bob' }]
        place(String(args.hostId), String(args.systemId), true)
        return { value: K.attachReport(String(args.systemId), name, q.get('report') === 'secrets') }
      }
      case 'registry_system_create': {
        if (q.get('hosterr') === 'prefix' || systems.some((s) => s.prefix === args.prefix)) fail('registry_prefix_taken', { prefix: args.prefix })
        const id = `7b8c9d0e-0000-4000-8000-0000000000${String(++created).padStart(2, '0')}`
        systems = [...systems, { id, name: String(args.name), prefix: String(args.prefix), area: (args.area as string | null) ?? null, created_at: new Date().toISOString(), created_by: 'alice' }]
        return { value: place(String(args.hostId), id, true) }
      }
      case 'registry_host_assign':
        return { value: place(String(args.hostId), String(args.systemId), true) }
      case 'registry_host_unassign':
        if (!args.systemId) fail('registry_invalid', { detail: 'systemId is required' })
        return { value: place(String(args.hostId), String(args.systemId), false) }
      case 'registry_system_delete': {
        // The contract of job-8nok: the hosts leave the system first, then its knowledge base and issue database go.
        const s = systems.find((x) => x.id === args.system)
        if (!s || q.get('kbdelete') === 'missing') fail('system_not_found', { system: args.system })
        if (args.confirmName !== s!.name) fail('system_name_mismatch', { system: args.system })
        if (q.get('kbdelete') === 'busy') fail('system_busy', { system: args.system })
        const left = hosts.filter((h) => h.system_ids.includes(s!.id)).map((h) => h.host_id)
        hosts = hosts.map((h) => ({ ...h, system_ids: h.system_ids.filter((x) => x !== s!.id) }))
        systems = systems.filter((x) => x.id !== s!.id)
        void emit('kb_changed', { revision: Date.now(), kb_seq: 3, documents: [], notes: [], facts: true, settings: true })
        return { value: new Promise((res) => setTimeout(() => res({ system: s!.id, unassignedHosts: left, removed: { knowledge: true, issues: true } }), 400)) }
      }
      case 'kb_overview':
        if (mode === 'error') fail('kb_unavailable', { detail: 'the knowledge base is not open' })
        return { value: mode === 'empty' ? { systems: [], unassigned_hosts: [] } : K.overview }
      case 'kb_document': {
        const s = subject(String(args.kind), String(args.id))
        const exists = args.id === K.SHOP || args.id === K.WEB01
        return { value: K.document(args.kind as 'system' | 'host', String(args.id), s.name, exists) }
      }
      case 'kb_facts': {
        if (q.get('kbfacts') === 'error') fail('kb_unavailable', { detail: 'the knowledge base is not open' })
        const s = subject(String(args.kind), String(args.id))
        return { value: K.facts(args.kind as 'system' | 'host', String(args.id), s.name, hosts) }
      }
      case 'kb_notes': {
        // A host's notes of its current systems and its unplaced ones; those of a system it left stay hidden.
        const s = subject(String(args.kind), String(args.id))
        if (args.id !== K.WEB01 || !s.host) return { value: { document_id: `${args.kind}:${args.id}`, notes: [] } }
        const ids = s.host.system_ids
        const notes = K.NOTES.notes.filter((n) => (n.system_id === null || ids.includes(n.system_id)) && (!args.system || n.system_id === args.system))
        return { value: { ...K.NOTES, notes } }
      }
      case 'kb_settings_get':
      case 'kb_settings_set': {
        const s = subject(String(args.kind), String(args.id))
        const key = `${args.kind}:${args.id}`
        if (cmd === 'kb_settings_set') {
          if (q.get('kbsave') === 'error') fail('kb_error', { detail: 'Permission denied (os error 13)' })
          switches.set(key, { disabled: args.disabled as string[], off: Boolean(args.collectionDisabled) })
          void emit('kb_changed', { revision: Date.now(), kb_seq: 2, documents: [], notes: [], facts: false, settings: true })
        }
        const sw = switches.get(key) ?? { disabled: [], off: false }
        return { value: K.settings(args.kind as 'system' | 'host', String(args.id), s.name, sw.disabled, sw.off, s.bySystem) }
      }
      default:
        return undefined
    }
  }

  const until = async (fn: () => unknown, ms = 5000) => {
    const end = performance.now() + ms
    while (!fn() && performance.now() < end) await new Promise((r) => setTimeout(r, 30))
  }
  const el = <T extends HTMLElement>(testid: string) => document.querySelector<T>(`[data-testid=${testid}]`)
  const SEL: Record<string, { kind: 'system' | 'host'; id: string }> = {
    shop: { kind: 'system', id: K.SHOP },
    web01: { kind: 'host', id: K.WEB01 },
    db01: { kind: 'host', id: K.DB01 },
    mail01: { kind: 'host', id: K.MAIL01 },
    bare: { kind: 'host', id: K.BARE },
    web02: { kind: 'host', id: K.WEB02 },
    web04: { kind: 'host', id: K.WEB04 },
    intra01: { kind: 'host', id: K.INTRA01 },
  }

  async function scenario(): Promise<void> {
    if (q.get('kbadded') === '1' && q.get('view') !== 'kb') {
      const h = K.addedHost
      void emit('registry_system_added', K.addedSystem)
      void emit('registry_host_observed', { host_id: h.host_id, machine_name: h.machine_name, address: h.address, connected: h.connected, added_by_agent: h.added_by_agent, system_ids: h.system_ids, lookup: { state: 'unknown' } })
      await until(() => el('toast-agent-added'))
    }
    if (q.get('view') === 'kb') {
      showView('kb')
      await until(() => kb.loaded)
      const sel = q.get('kbsel')
      if (sel && SEL[sel]) selectTarget(SEL[sel], (q.get('kbtab') as KbTab) ?? undefined)
      else if (q.get('kbtab')) kb.tab = q.get('kbtab') as KbTab
      await until(() => !kb.detailLoading)
      await nextTick()
      if (q.get('kbplain') === '1') el('kb-document-plain')?.click()
      if (q.get('kbjump') === '1') {
        await until(() => el('kb-agent-fact-collected'))
        el('kb-agent-fact-collected')?.click()
        await new Promise((r) => setTimeout(r, 200))
      }
      if (q.get('kbout') === '1') {
        el('kb-unassign')?.click()
        await until(() => el('kb-status'))
      }
      if (q.get('kbchoose') === '1') {
        el('kb-choose-system')?.click()
        await until(() => el<HTMLFormElement>('host-dialog') && el<HTMLFormElement>('host-dialog')?.dataset.lookup !== 'looking')
        await until(() => el('host-dialog-clones'))
      }
      if (q.get('kbadd') === '1') {
        el('kb-add-system')?.click()
        await until(() => el<HTMLFormElement>('host-dialog')?.dataset.lookup === 'known')
      }
      const del = q.get('kbdelete')
      if (del) {
        el('kb-system-delete')?.click()
        await until(() => el('system-delete-name'))
        await nextTick()
        const name = systems.find((s) => s.id === kb.selected?.id)?.name ?? ''
        const field = el<HTMLInputElement>('system-delete-name')
        const typed = del === 'wrong' ? name.toLowerCase() : del === 'open' ? '' : name
        if (field && typed) {
          field.value = typed
          field.dispatchEvent(new Event('input', { bubbles: true }))
          await nextTick()
        }
        if (del === 'wrong' || del === 'done' || del === 'missing' || del === 'busy') {
          el('system-delete-ok')?.click()
          await until(() => (del === 'done' ? el('toast-system-deleted') : el('system-delete-name-error') || el('system-delete-problem')))
        }
      }
      if (q.get('kbchange') === '1' || q.get('kbsave') === 'error') {
        await until(() => el('kb-collector'))
        document.querySelector<HTMLInputElement>('[data-testid=kb-collector][data-id="linux.listening"]')?.click()
        if (q.get('kbsave') === 'error') {
          await nextTick()
          el('kb-settings-save')?.click()
          await until(() => el('kb-settings-error'))
        }
      }
    }
    if (!hostState) return
    // A connect recorded mail01; in the standalone mode the window never asks a server.
    const payload = standalone ? { ...K.observed('offline'), lookup: { state: 'not_known_now', reason: 'registry_unavailable' } } : K.observed(hostState)
    void emit('registry_host_observed', payload)
    await until(() => el('toast-host-choose'))
    if (q.get('hostdialog') !== '1' && !q.get('report')) return
    el('toast-host-choose')?.click()
    await until(() => el('host-dialog'))
    await until(() => el<HTMLFormElement>('host-dialog')?.dataset.lookup !== 'looking')
    const pick = q.get('report') ? 'attach0' : q.get('hostpick')
    if (pick) {
      const radio = pick.startsWith('attach') ? el(`host-choice-attach-${pick.slice(6)}`) : el(`host-choice-${pick}`)
      radio?.click()
      await nextTick()
      if (pick === 'new') {
        const set = (testid: string, v: string) => {
          const i = el<HTMLInputElement>(testid)
          if (i) {
            i.value = v
            i.dispatchEvent(new Event('input', { bubbles: true }))
          }
        }
        set('host-system-name', 'Mail')
        set('host-system-prefix', q.get('hosterr') === 'prefix' ? 'shop' : 'mail')
        set('host-system-area', 'office')
      }
      if (pick === 'existing') {
        const s = el<HTMLSelectElement>('host-system-existing')
        if (s) {
          s.value = K.SHOP
          s.dispatchEvent(new Event('change', { bubbles: true }))
        }
      }
    }
    if (q.get('hostsubmit') === '1' || q.get('report')) {
      await nextTick()
      el('host-submit')?.click()
      await new Promise((r) => setTimeout(r, 300))
    }
  }

  // For the keyboard checks of scripts/preview-shots.mjs: a connect records mail01 now.
  ;(window as unknown as { __kbPreview: unknown }).__kbPreview = {
    observe: (state: string) => void emit('registry_host_observed', standalone ? { ...K.observed('offline'), lookup: { state: 'not_known_now', reason: 'registry_unavailable' } } : K.observed(state)),
  }

  return { handle, scenario }
}
