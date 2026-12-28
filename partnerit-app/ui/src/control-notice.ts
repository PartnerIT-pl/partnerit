// Says when control of a remote desktop goes back to the agents. While the agents hold control the core drops the
// user's keys and pointer without an error (9.3c), so the desktop view's bar ("View only") is the only sign of it on
// screen. A change the user did not watch happen (an agent or another window resumed the session) is easy to miss
// while typing, so it is also announced politely, in words; after the user's own "Give back control" the same words
// confirm it. Every linked core's sessions count: a desktop tab of a core that is not the active one is controlled the
// same way.
import { watch } from 'vue'
import { announce } from './notify'
import { everyCoreSessions, isDesktopKind, sessionOf } from './services'
import { isKept } from './session-control'
import { tellsOf } from './tab-windows'
import type { SessionRow } from './api'

type T = (key: string, named?: Record<string, unknown>) => string

const SEP = '\u0000'

const held = (): string[] =>
  everyCoreSessions()
    .filter((s) => isDesktopKind(s.kind) && s.paused)
    .map((s) => [s.core ?? '', s.kind, s.name].join(SEP))

/** Starts watching the session rows; once, after the services are read. */
export function watchControl(t: T): void {
  watch(held, (now, before) => {
    for (const key of before ?? []) {
      if (now.includes(key)) continue
      const [core, kind, name] = key.split(SEP) as [string, SessionRow['kind'], string]
      // A session that ended is told by its own row and tab; only a session that still runs has changed hands.
      const row = sessionOf(name, kind, core || null)
      if (row && !isKept(row) && tellsOf(core || null, kind as 'rdp' | 'vnc' | 'web', name)) announce(t('rdp.control.lost', { name }))
    }
  })
}
