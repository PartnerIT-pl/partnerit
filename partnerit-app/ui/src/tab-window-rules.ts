// The rules of tabs in windows of their own that need no page. No imports at run time: scripts/check-tab-windows.mjs runs them.
//
// A question is asked in one window: the one that has the tab the question belongs to, else the main one. Every window works
// that out from the same list of tabs, so they agree; the window process still has the last word (`question_claim`), since a
// tab may be on its way while a question arrives.

/** What a tab is known by in every window (api.ts `TabData`, the parts that name it). */
export interface Named {
  id: string
  window: string
  tab: { kind: string; core: string; terminal?: string | null; session?: string | null; of?: string | null }
}

/** What a question is about. `terminal`: the agent that caused it, when the core said so and its terminal is known. */
export interface About {
  kind: 'ssh' | 'console' | 'rdp' | 'vnc' | 'web'
  core: string | null
  session?: string | null
  terminal?: string | null
}

const SESSION_TABS = ['session_view', 'person']

/** The tab of a question among those the window process knows: the agent's that caused it, else the one that shows the session. */
export function tabAbout<T extends Named>(tabs: readonly T[], about: About): T | undefined {
  const here = tabs.filter((p) => p.tab.core === about.core)
  const agent = about.terminal ? here.find((p) => p.tab.terminal === about.terminal) : undefined
  if (agent || !about.session) return agent
  const terminal = about.kind === 'ssh' || about.kind === 'console'
  return here.find((p) => p.tab.session === about.session && (terminal ? SESSION_TABS.includes(p.tab.kind) && (p.tab.of ?? 'ssh') === about.kind : p.tab.kind === about.kind))
}

/** The window that asks a question that belongs to `tab`. */
export const asker = (tab: Named | undefined): string => tab?.window ?? 'main'

/** Why a tab cannot go to another window now; null when it can. */
export function stuck(status: 'starting' | 'running' | 'ended' | 'error', loggingIn = false): 'starting' | 'ended' | null {
  if (status === 'starting' || loggingIn) return 'starting'
  return status === 'running' ? null : 'ended'
}

/** The order of the strip once `keys` (a tab, or a pair) stand before the tab that is at `index` now (its end: the length). */
export function reordered(order: readonly number[], keys: readonly number[], index: number): number[] {
  const rest = order.filter((k) => !keys.includes(k))
  const next = order.slice(Math.max(0, index)).find((k) => !keys.includes(k))
  const at = next === undefined ? rest.length : rest.indexOf(next)
  return [...rest.slice(0, at), ...order.filter((k) => keys.includes(k)), ...rest.slice(at)]
}

// ---- the claims

export interface Wanted {
  key: string
  queue: string
  id: number | string
  core: string | null
  /** The tab it belongs to, when the window process knows it. */
  tab: string | null
}
export interface ClaimDeps {
  claim: (q: Wanted) => Promise<{ mine: boolean; window: string }>
  release: (q: Wanted) => Promise<void>
  /** What `mine` answers has changed. */
  changed: () => void
  /** The main window: it asks also when the claim itself failed, since a question must be asked somewhere. */
  main: boolean
  retryMs?: number
}

/**
 * Holds the questions this window asks. `want` gives all of them each time they change: a new one is claimed and is shown only
 * once it is this window's; one that has gone, or whose tab has left, is let go at once. A question another window still
 * holds (its tab is on its way here) is asked for again until it is free.
 */
export function createClaims(deps: ClaimDeps) {
  const held = new Map<string, { q: Wanted; mine: boolean }>()
  async function ask(h: { q: Wanted; mine: boolean }): Promise<void> {
    while (held.get(h.q.key) === h && !h.mine) {
      const mine = await deps.claim(h.q).then((c) => c.mine, () => deps.main)
      if (held.get(h.q.key) !== h) {
        // It left while the answer was on its way; nobody is to wait for a window that does not ask.
        if (mine) void deps.release(h.q).catch(() => {})
        return
      }
      if (mine) {
        h.mine = true
        deps.changed()
      } else await new Promise((r) => setTimeout(r, deps.retryMs ?? 250))
    }
  }
  return {
    mine: (key: string): boolean => Boolean(held.get(key)?.mine),
    want(list: readonly Wanted[]): void {
      let less = false
      for (const [key, h] of held) {
        const now = list.find((q) => q.key === key)
        if (now) {
          h.q = now
          continue
        }
        held.delete(key)
        less ||= h.mine
        if (h.mine) void deps.release(h.q).catch(() => {})
      }
      for (const q of list) {
        if (held.has(q.key)) continue
        const h = { q, mine: false }
        held.set(q.key, h)
        void ask(h)
      }
      if (less) deps.changed()
    },
  }
}
