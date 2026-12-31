// What the parts of the description of an item (KbDescription.vue) share: the words of the facts, and which fact is marked.
import { inject, provide, type InjectionKey } from 'vue'
import type { AgentFact, HostFacts } from '../kb-api'
import type { FactText } from '../kb-fact-text'

export interface FactsContext {
  text: FactText
  /** The facts of several hosts are shown, so each block says whose it is. */
  system: boolean
  /** The collected fact a conflict led to (`<host>-<fact>`); marked until another one is. */
  target: string | null
  /** The facts whose value just changed, marked for a moment. */
  changed: ReadonlySet<string>
  /** Goes to the collected fact an agent's or a person's fact differs from. */
  showCollected: (h: HostFacts, f: AgentFact) => void
  /** Whether something is filtered, so a table shows every row that is left. */
  filtering: boolean
}
const KEY: InjectionKey<FactsContext> = Symbol('kb-facts')
export const provideFacts = (context: FactsContext) => provide(KEY, context)
export const useFacts = () => inject(KEY)!

/** A fact's place on the page: fact ids are the knowledge base's own, the host keeps them apart in a system's view. */
export const factId = (h: HostFacts, id: string) => `${h.host_id}-${id}`
export const elementId = (h: HostFacts, id: string) => `kb-fact-${factId(h, id)}`
export const nameOf = (h: HostFacts) => h.given_name ?? h.machine_name ?? h.short_id
