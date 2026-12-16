// The tree of workspaces (GET /api/manager/knowledge/workspaces), read once per page load: the options of the filter by
// workspace, and the path of the workspace a system is in. Every signed-in person may read the whole tree. The pages only
// show it: workspaces are made and changed in the application. While there are none, the pages show nothing of them.
import type { WorkspaceRow } from '~/utils/api-types'

let pending: Promise<void> | null = null

export function useWorkspaces() {
  const rows = useState<WorkspaceRow[] | null>('workspaces', () => null)
  const session = useSession()

  onMounted(() => {
    if (rows.value || pending) return
    pending = (async () => {
      let found: WorkspaceRow[] = []
      try {
        if (!(await session.ensure())) return
        found = (await $fetch<{ v: number; items: WorkspaceRow[] }>('/api/manager/knowledge/workspaces')).items
      } catch {
        // No tree (an older server, a refusal): no filter. The view's own request reports a lost session.
      } finally {
        rows.value = found
        pending = null
      }
    })()
  })

  const text = (row: WorkspaceRow) => row.path.join(' / ')
  return {
    /** Whether the organisation has workspaces at all. */
    any: computed(() => (rows.value ?? []).length > 0),
    options: computed(() => (rows.value ?? []).map((row) => ({ value: row.workspace_id, label: text(row) }))),
    /** "Client Aurora / Production"; null for no workspace and for one the tree does not name. */
    path: (id: string | null | undefined): string | null => {
      const row = id ? rows.value?.find((r) => r.workspace_id === id) : undefined
      return row ? text(row) : null
    },
  }
}
