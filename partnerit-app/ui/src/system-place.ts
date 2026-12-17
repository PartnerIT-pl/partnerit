// Where a system is, said beside its name when the name alone could mean two. Names and prefixes may repeat in different
// workspaces (a prefix is unique within one), so in a list, a choice or an issue "Shop" would be read as the wrong one.
import { computed } from 'vue'
import { kb } from './kb'
import { hasWorkspaces, pathText, rowById } from './workspace-scope'

type T = (key: string, named?: Record<string, unknown>) => string
interface Sys {
  id: string
  name: string
  prefix?: string
}

const counts = computed(() => {
  const n = new Map<string, number>()
  const add = (k: string) => n.set(k, (n.get(k) ?? 0) + 1)
  for (const s of kb.systems) {
    add(`name:${s.name.toLowerCase()}`)
    add(`prefix:${s.prefix}`)
  }
  return n
})

/** The path of the workspace a system is in, or the words of "none"; empty while there are no workspaces. */
export function workspaceOfSystem(t: T, id: string): string {
  if (!hasWorkspaces()) return ''
  const row = rowById(kb.systems.find((s) => s.id === id)?.workspace)
  return row ? pathText(row) : t('workspaces.none')
}

/** The same, only for a system that shares its name or its prefix with another one. */
export function placeBeside(t: T, s: Sys): string {
  const known = kb.systems.find((x) => x.id === s.id)
  if (!known) return ''
  const shared = (counts.value.get(`name:${known.name.toLowerCase()}`) ?? 0) > 1 || (counts.value.get(`prefix:${known.prefix}`) ?? 0) > 1
  return shared ? workspaceOfSystem(t, s.id) : ''
}

const withPlace = (text: string, place: string) => (place ? `${text} · ${place}` : text)
/** "Shop", or "Shop · Client Aurora / Test" when another system has its name or prefix. */
export const systemWords = (t: T, s: Sys): string => withPlace(s.name, placeBeside(t, s))
/** An option of a choice: "Shop (shop)", with the workspace as above, or always (`always`). */
export const systemOption = (t: T, s: Sys & { prefix: string }, always = false): string =>
  withPlace(t('registry.dialog.field.systemOption', { name: s.name, prefix: s.prefix }), always ? workspaceOfSystem(t, s.id) : placeBeside(t, s))
