// PREVIEW-ONLY: the events of the mocked window. An event of a core reaches the page as `{ core, payload }`
// (src-tauri/src/links.rs, api.ts `listenCore`); the window's own events (`app-state`, `cores-changed`, the questions of
// ssh while a core is linked) are sent as they are. Without a core named, the event is the active core's.
import { emit as emitRaw } from '@tauri-apps/api/event'
import { shownCore } from '../api'

const CORE_EVENTS = new Set([
  'ssh-prompts',
  'rdp-prompts',
  'vnc-prompts',
  'console-prompts',
  'web-prompts',
  'secret-prompts',
  'approvals',
  'approvals-ended',
  'agents',
  'agent_ended',
  'sessions',
  'rdp-powershell',
  'sync',
  'incidents',
  'kb_changed',
  'issues_changed',
  'workspaces-changed',
  'registry_host_observed',
  'registry_system_added',
  'registry_hosts_merged',
  'core-question',
  'core-question-withdrawn',
  'tools-status',
  'link_quality',
  'core-events-missed',
  'core-refused-steps',
  'file-transfer',
  'web-download',
  'display_sessions',
  'core-x11-notice',
  'windows-session',
  'sessions-prompts',
  'session-handover-outcome',
  'user-open-attempt',
])

export function emit(event: string, payload?: unknown, core?: string): Promise<void> {
  if (!CORE_EVENTS.has(event)) return emitRaw(event, payload)
  return emitRaw(event, { core: core ?? shownCore() ?? 'local', payload })
}
