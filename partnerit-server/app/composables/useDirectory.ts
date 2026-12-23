// Names for the identifiers of systems and hosts that the rows of incidents, audit records and issues carry. Those rows
// hold only the identifier; the names are in the registry of systems (GET /api/manager/knowledge/registry), which the
// pages read once per page load (its first 200 systems, the most recently seen). A system or a host without a registry
// entry has no name, and the pages show its identifier. For an operator the registry holds their own systems only.
// Names and prefixes may repeat in different workspaces: a system that shares its name is named with its workspace.
import type { Page, RecordKind, RegistryRow } from '~/utils/api-types'

interface Directory {
  systems: Record<string, string>
  /** The workspace of each named system (an identifier), where it has one. */
  workspaces: Record<string, string>
  hosts: Record<string, string>
  /** The records that are no machines: clusters and cloud accounts. */
  targets: Record<string, RecordKind>
}

let pending: Promise<void> | null = null

export function useDirectory() {
  const directory = useState<Directory | null>('directory', () => null)
  const session = useSession()

  onMounted(() => {
    if (directory.value || pending) return
    pending = (async () => {
      const found: Directory = { systems: {}, workspaces: {}, hosts: {}, targets: {} }
      try {
        if (!(await session.ensure())) return
        const page = await $fetch<Page<RegistryRow>>('/api/manager/knowledge/registry', { query: { limit: 200 } })
        for (const system of page.items) {
          if (system.name) found.systems[system.system_id] = system.name
          if (system.workspace) found.workspaces[system.system_id] = system.workspace
          for (const host of system.hosts ?? []) {
            if (isTarget(host)) {
              found.targets[host.host_id] = host.kind!
              found.hosts[host.host_id] = recordLabel(host)
            } else if (host.machine_name) found.hosts[host.host_id] = host.machine_name
          }
        }
      } catch {
        // No names: the identifiers are shown. The view's own request reports a refusal or a lost session.
      } finally {
        directory.value = found
        pending = null
      }
    })()
  })

  const { t } = useI18n()
  const workspaces = useWorkspaces()
  /** An own entry of a map keyed by an identifier a device sent: an identifier such as "constructor" is not an entry of the object's prototype. */
  const lookup = <T>(map: Record<string, T> | undefined, id: string): T | undefined => (map && Object.hasOwn(map, id) ? map[id] : undefined)
  /** How many systems have each name. */
  const shared = computed(() => {
    const n = new Map<string, number>()
    for (const name of Object.values(directory.value?.systems ?? {})) n.set(name.toLowerCase(), (n.get(name.toLowerCase()) ?? 0) + 1)
    return n
  })
  /** "Shop", or "Shop · Client Aurora / Test" when another system has the same name. `name`: the one a row carries. */
  const systemWords = (id: string | null | undefined, name?: string | null): string | null => {
    const own = name || (id && lookup(directory.value?.systems, id)) || null
    if (!id || !own || !workspaces.any.value || (shared.value.get(own.toLowerCase()) ?? 0) < 2) return own
    return `${own} · ${workspaces.path(lookup(directory.value?.workspaces, id)) ?? t('workspaces.none')}`
  }

  return {
    /** The named systems, as suggestions of a filter by system. */
    systemOptions: computed(() => Object.entries(directory.value?.systems ?? {}).map(([value, label]) => ({ value, label: systemWords(value, label) ?? label })).sort((a, b) => a.label.localeCompare(b.label))),
    systemName: (id: string | null | undefined): string | null => systemWords(id),
    systemWords,
    /** `cluster` or `cloud_account` for a record that is one; null for a machine and for a record the registry does not name. */
    targetKind: (id: string | null | undefined): RecordKind | null => (id && lookup(directory.value?.targets, id)) || null,
    hostName: (id: string | null | undefined): string | null => (id && lookup(directory.value?.hosts, id)) || null,
  }
}
