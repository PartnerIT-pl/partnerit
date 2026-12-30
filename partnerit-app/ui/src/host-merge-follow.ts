// After a merge of two host records, whoever made it: whatever in the page holds the absorbed record's identifier goes on
// with the kept one's. The event comes before `kb_changed`, so the shown page is on the kept host when the lists are read.
//
// A dialog that changes or deletes the absorbed record itself is left as it is: its answer was meant for that record, and
// the core refuses it (`registry_unknown_host`). It must never reach the kept host. So is the one that adds or edits a way in.
import { followWays } from './access'
import { listenShown } from './api'
import { MERGED_EVENT, mergeApi, mergeCount, merges } from './host-merge'
import { isNews, type MergedView } from './host-merge-rules'
import { readHostQuestions } from './host-questions'
import { followIssues } from './issues'
import { kb, selectTarget } from './kb'
import { forgetHost, registry } from './registry'

function followKb(gone: string, view: MergedView): void {
  const kept = view.kept.host_id
  // The switches being edited were the absorbed record's.
  delete kb.drafts[`host:${gone}`]
  const note = kb.noteDraft
  if (note?.target.kind === 'host' && note.target.id === gone) {
    note.target = { kind: 'host', id: kept }
    if (!note.noteId) {
      const ids = view.kept.system_ids
      note.systems = ids.length > 1 ? [...ids] : []
      if (!note.system || !ids.includes(note.system)) note.system = ids.length === 1 ? ids[0]! : null
    }
  }
  if (kb.selected?.kind !== 'host' || kb.selected.id !== gone) return
  const pane = kb.pane
  selectTarget({ kind: 'host', id: kept }, undefined, kb.via)
  // The page changes under the person; in a compact window the list stays when it was the list.
  kb.pane = pane
  registry.followed = view
}

/** Takes in one merge. False when the page has it already. */
export function takeMerge(view: MergedView): boolean {
  if (!merges.take(view)) return false
  const gone = view.absorbed.host_id
  forgetHost(gone)
  for (const m of registry.merged) if (m.view.kept.host_id === gone) m.view = { ...m.view, kept: view.kept }
  followKb(gone, view)
  followWays(gone, view.kept.host_id)
  followIssues(gone, view.kept.host_id)
  mergeCount.value++
  void readHostQuestions()
  if (isNews(view)) registry.merged.push({ view, seen: kb.open })
  return true
}

/** The merges while the page was away (link.ts), whoever made them, oldest first: all are followed, an agent's are announced. */
export async function reloadMerges(): Promise<void> {
  try {
    for (const view of await mergeApi.observed()) takeMerge(view)
  } catch {
    // Not logged in, or an older core without the command.
  }
}

export async function initHostMerges(): Promise<void> {
  await listenShown<MergedView>(MERGED_EVENT, (view) => void takeMerge(view))
}
