// PREVIEW-ONLY: the window process's part in tabs that have windows of their own (src-tauri/src/tab_windows.rs), for one page.
//   window=tab           the page is a window of tabs (`tab-1`); owned=agent,ssh,rdp,shell,web  the tabs it has (default: ssh)
//   away=agent,ssh,rdp   the main window, with these tabs in other windows (two in the first window, then one in each)
//   nothere=1            no window takes a tab: the offer ends
//   dropto=main|tab-2|new  where a tab goes that is released outside (default: new)
//   drag=strip|half|out  a tab (dragtab=3) is being dragged there, for the pictures; coming=1  a tab of another window is dragged
import { emit as send, listen } from '@tauri-apps/api/event'
import { mockWindows } from '@tauri-apps/api/mocks'
import { nextTick } from 'vue'
import { shownCore, TAB_DRAG_EVENT, TAB_OFFER_ENDED_EVENT, TAB_OFFER_EVENT, TAB_PLACE_EVENT, type PlacedTab, type TabData } from '../api'
import { workspace } from '../workspace'

/** An event as it comes from Rust: a copy, which nothing changes afterwards. */
const emit = (event: string, payload: unknown) => send(event, JSON.parse(JSON.stringify(payload)))

export function tabWindowsPreview(q: URLSearchParams) {
  const own = q.get('window') === 'tab' ? 'tab-1' : 'main'
  if (own !== 'main') mockWindows(own, 'main')
  const core = () => shownCore() ?? 'local'
  const DATA: Record<string, () => TabData> = {
    shell: () => ({ kind: 'terminal', core: core(), terminal: 'term-moved-1', name: 'Logs' }),
    agent: () => ({ kind: 'agent', core: core(), terminal: 'term-agent-1', agent: 'claude' }),
    ssh: () => ({ kind: 'session_view', core: core(), terminal: 'term-view-ssh-2', session: 'ssh-2', of: 'ssh' }),
    person: () => ({ kind: 'person', core: core(), terminal: 'term-view-user-web01', session: 'user-web01', of: 'ssh', host: 'web01.example.test' }),
    rdp: () => ({ kind: 'rdp', core: core(), session: 'ai-win-app01' }),
    web: () => ({ kind: 'web', core: core(), session: 'ai-web-admin-example-test' }),
  }
  let turn = 10
  let tabs: PlacedTab[] | null = null
  const known = (): PlacedTab[] =>
    (tabs ??= (own === 'main' ? (q.get('away')?.split(',') ?? []) : (q.get('owned') ?? 'ssh').split(','))
      .filter(Boolean)
      .map((name, i) => ({ id: `t${i + 1}`, window: own === 'main' ? `tab-${i < 2 ? 1 : i}` : own, generation: i + 1, tab: DATA[name](), offer: null })))
  const same = (a: TabData, b: TabData) => a.core === b.core && (a.terminal ? a.terminal === b.terminal : a.kind === b.kind && a.session === b.session)
  const claims = new Map<string, string>()

  /** The tab `p` is offered to this window, as when it is docked here. */
  function offerHere(p: PlacedTab, index: number | null = null): void {
    p.offer = { offer: ++turn, to: own, index }
    void emit(TAB_OFFER_EVENT, p)
  }
  function handle(cmd: string, args: Record<string, unknown>): { value: unknown } | undefined {
    switch (cmd) {
      case 'tab_window_state':
        return { value: { window: own, tabs: known().map((p) => ({ ...p })) } }
      case 'tab_move': {
        const tab = args.tab as TabData
        let p = known().find((x) => same(x.tab, tab))
        if (!p) known().push((p = { id: `t${++turn}`, window: own, generation: 0, tab, offer: null }))
        p.tab = tab
        const to = args.to === 'new' ? 'tab-9' : String(args.to)
        p.offer = { offer: ++turn, to, index: (args.index as number | null) ?? null }
        const { id, offer } = p
        const moved = p
        setTimeout(() => {
          if (q.get('nothere') === '1') {
            moved.offer = null
            return void emit(TAB_OFFER_ENDED_EVENT, { id, offer: offer!.offer, to, window: own, why: 'timeout', code: null })
          }
          Object.assign(moved, { window: to, generation: ++turn, offer: null })
          void emit(TAB_PLACE_EVENT, { ...moved, from: own, why: 'moved', index: offer!.index })
        }, 60)
        return { value: { ...p } }
      }
      case 'tab_accept': {
        const p = known().find((x) => x.id === args.id)!
        const from = p.window
        Object.assign(p, { window: own, generation: ++turn, offer: null })
        void emit(TAB_PLACE_EVENT, { ...p, from, why: 'moved', index: null })
        return { value: { ...p } }
      }
      case 'tab_closed':
        tabs = known().filter((x) => x.id !== args.id)
        return { value: null }
      case 'tab_drop':
        return { value: { to: args.outside ? (q.get('dropto') ?? 'new') : null, strip: false, index: null } }
      case 'question_claim': {
        const key = `${args.queue}:${args.coreId}:${args.id}`
        const owner = known().find((p) => p.id === args.tab)?.window
        const window = owner && owner !== own ? owner : (claims.get(key) ?? own)
        claims.set(key, window)
        return { value: { mine: window === own, window } }
      }
      case 'question_release':
        claims.delete(`${args.queue}:${args.coreId}:${args.id}`)
        return { value: null }
      case 'tab_refuse':
      case 'tab_name_set':
      case 'tab_window_title':
      case 'tab_window_focus':
      case 'tab_drag':
      case 'tab_drag_here':
        return { value: null }
    }
    return undefined
  }

  /** The drag for the pictures: the page's own handlers, with events of a script. */
  async function drag(where: string): Promise<void> {
    Element.prototype.setPointerCapture = () => {}
    const tabsOf = [...document.querySelectorAll<HTMLElement>('.tab')]
    const from = tabsOf[Number(q.get('dragtab') ?? 3) - 1]
    const a = from.getBoundingClientRect()
    const deck = document.querySelector('.deck')!.getBoundingClientRect()
    const first = tabsOf[0].getBoundingClientRect()
    const [x, y] = where === 'strip' ? [first.left + 10, first.top + 18] : where === 'half' ? [deck.left + deck.width * 0.72, deck.top + deck.height * 0.4] : [window.innerWidth + 60, 260]
    const send = (type: string, at: number, top: number, target: EventTarget) => target.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, pointerId: 1, pointerType: 'mouse', button: 0, buttons: 1, clientX: at, clientY: top }))
    send('pointerdown', a.left + 20, a.top + 14, from.querySelector('[role=tab]')!)
    send('pointermove', a.left + 60, a.top + 30, window)
    send('pointermove', x, y, window)
    await nextTick()
  }

  return {
    handle,
    own,
    /** The main window asks the other windows to give their tabs back: here they are offered at once. */
    async start(): Promise<void> {
      if (own !== 'main') return
      await listen<{ ids: string[]; act: string }>('tab-ask', ({ payload }) => {
        if (payload.act === 'return') for (const p of known().filter((x) => payload.ids.includes(x.id) && x.window !== own)) offerHere(p)
      })
    },
    async scenario(): Promise<void> {
      if (own !== 'main') {
        const n = known().length
        for (let i = 0; i < 60 && workspace.tabs.length + workspace.desktops.length < n; i++) await new Promise((r) => setTimeout(r, 50))
        await new Promise((r) => setTimeout(r, 300))
      }
      if (q.get('coming') === '1') await emit(TAB_DRAG_EVENT, { from: 'tab-8', active: true })
      if (q.get('awaymenu') === '1') document.querySelector<HTMLElement>('[data-testid=bar-windows]')?.click()
      if (q.get('drag')) await drag(q.get('drag')!)
    },
    /** For the keyboard checks. */
    acts: {
      /** A tab of another window comes to this one, at a place of the strip. */
      dock: (id: string, index: number | null = null) => offerHere(known().find((p) => p.id === id)!, index),
      /** The window `window` was closed by its frame. */
      closeWindow: (window: string) => {
        for (const p of known().filter((x) => x.window === window)) {
          Object.assign(p, { window: own, generation: ++turn, offer: null })
          void emit(TAB_PLACE_EVENT, { ...p, from: window, why: 'window_closed', index: null })
        }
      },
      /** Another window asked this one's tab for something. */
      ask: (ids: string[], act: 'show' | 'return') => emit('tab-ask', { ids, act }),
    },
  }
}
