// Says when control of a remote desktop goes back to the agents. While the agents hold control the core drops the
// user's keys and pointer without an error (9.3c), so the desktop view's bar ("View only") is the only sign of it on
// screen. A change the user did not watch happen (an agent or another window resumed the session) is easy to miss
// while typing, so it is also announced politely, in words; after the user's own "Give back control" the same words
// confirm it.
import { watch } from 'vue'
import { announce } from './notify'
import { isDesktopKind, services, sessionOf } from './services'
import type { SessionRow } from './api'

type T = (key: string, named?: Record<string, unknown>) => string

const held = (): string[] =>
  services.sessions.filter((s) => isDesktopKind(s.kind) && s.paused).map((s) => `${s.kind}\u0000${s.name}`)

/** Starts watching the session rows; once, after the services are read. */
export function watchControl(t: T): void {
  watch(held, (now, before) => {
    for (const key of before ?? []) {
      if (now.includes(key)) continue
      const [kind, name] = key.split('\u0000') as [SessionRow['kind'], string]
      // A session that ended is told by its own row and tab; only a session that still runs has changed hands.
      if (sessionOf(name, kind)) announce(t('rdp.control.lost', { name }))
    }
  })
}
