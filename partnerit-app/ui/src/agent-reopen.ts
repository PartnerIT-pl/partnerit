// What the page does with an agent that runs in its core with no tab in the window (job-48yx). Closing the window ends
// nothing: the core keeps its agents (Wiki, page Tips-and-tricks), and the page restores no tabs. After the window is opened
// again the Sessions panel lists such an agent; the owner decided (2026-12-21) that it offers two things:
//   - Show: a tab again on the agent's terminal. The terminal is the core's and goes on with the same conversation, the
//     same guard, approvals and audit; the new tab attaches to it as a page reload does: the core paints the screen as it
//     has it now, with the terminal's history (crates/services/src/terminals.rs `terminal_subscribe`, partnerit-core
//     `terminal.attach`). The terminal is first sized to the tab, so the agent's program draws itself for that size.
//     Closing that tab later ends the agent, as closing any agent's tab does;
//   - End: the launch ends in the core as when its tab is closed (`terminal_close`), with the same question about the
//     programs it left running on its display (agent-programs.ts). The core records the end as the person's
//     (`person_ended`), not as a closed tab.
// An agent that has a tab is shown and closed through that tab.
//
// The decisions are here, with what they act on passed in, so that scripts/check-agent-reopen.mjs can run them in Node;
// agent-actions.ts binds them to the workspace and the window's commands. It imports nothing at run time.

/** The agent as the Sessions panel lists it (the fields of `AgentView` this needs). */
export interface AgentRef {
  terminal: string
  /** The agent's core; none: the active core. */
  core?: string | null
  cli: string
  /** True only in a view taken while the launch ends. */
  ended?: boolean
}

/** An error as the window gives it (`ApiError`). */
export interface Problem {
  code: string
  data?: unknown
}

/**
 * Why Show or End could not be done, for the interface to say:
 * - `core_not_linked`: the agent's core is not linked now (its link is down); nothing was done, the agent goes on;
 * - `agent_gone`: the launch is no longer in its core (it ended meanwhile); there is nothing to show or end;
 * - `question_open` (End only): another agent's programs question is shown; nothing was done, End can be pressed again
 *   once it is answered;
 * - any other code: the window's or the core's own error, as `error` carries it.
 */
export type ProblemCode = 'core_not_linked' | 'agent_gone' | 'question_open' | (string & {})

export type ReopenOutcome<T> =
  /** A tab shows the agent: `opened` a new one, else its open tab was shown. */
  | { ok: true; tab: T; opened: boolean }
  | { ok: false; code: ProblemCode; error: Problem | null }

export type EndOutcome =
  /** The launch has ended in the core. */
  | { outcome: 'ended' }
  /** Programs the agent started still run: the programs question is shown (AgentProgramsDialog.vue) and ends it. */
  | { outcome: 'asked' }
  /** The agent has a tab: it was closed as the person closes it (with the same question when programs run). */
  | { outcome: 'tab' }
  | { outcome: 'failed'; code: ProblemCode; error: Problem | null }

const NOT_LINKED = 'core_not_linked'
/** The core's answer for a terminal it no longer has (crates/services/src/pty_host.rs). */
const NO_TERMINAL = 'terminal_not_found'

const asProblem = (e: unknown): Problem =>
  typeof e === 'object' && e !== null && typeof (e as { code?: unknown }).code === 'string' ? (e as Problem) : { code: 'failed', data: String(e) }

/** The code the interface shows for an error of the window or the core. */
export function problemCode(e: unknown): ProblemCode {
  const code = asProblem(e).code
  return code === NO_TERMINAL ? 'agent_gone' : code
}

/** What Show acts on. `T` is the page's tab. */
export interface ReopenDeps<T> {
  /** Whether the agent's core is known to be not linked now. */
  linkDown(core: string | null): boolean
  /** Whether the agent is still on its core's list of running agents. */
  listed(a: AgentRef): boolean
  /** The open tab of the agent's terminal, also one still opening. */
  tabOf(a: AgentRef): T | undefined
  /** Shows an open tab and gives it the keyboard. */
  show(tab: T): void
  /** Makes a shown agent tab whose terminal is opened by `opener` (TerminalSession's `Opener`). */
  open(a: AgentRef, opener: (cols: number, rows: number) => Promise<{ id: string }>): T
  /** Resolves once the tab's terminal has started: with null, or with the error that stopped it. */
  started(tab: T): Promise<Problem | null>
  /** Removes a tab that could not be opened, leaving the agent's terminal in the core alone. */
  drop(tab: T): Promise<void>
  /** `terminal_resize` of the agent's terminal on its core. */
  resize(terminal: string, cols: number, rows: number, core: string | null): Promise<void>
}

/**
 * The tab's opener: the agent's terminal sized to the tab, then its id. The terminal is the core's already; sizing it
 * first makes the agent's program redraw for the tab (SIGWINCH), and the paint that follows the subscription shows it.
 * A fresh agent tab gets that size with its start instead.
 */
export function reopenOpener(resize: ReopenDeps<unknown>['resize'], terminal: string, core: string | null) {
  return async (cols: number, rows: number): Promise<{ id: string }> => {
    await resize(terminal, cols, rows, core)
    return { id: terminal }
  }
}

/** The agent's tab: its open one shown, else a new one on its running terminal (see the top of this file). */
export async function reopenAgent<T>(deps: ReopenDeps<T>, a: AgentRef): Promise<ReopenOutcome<T>> {
  const core = a.core ?? null
  const open = deps.tabOf(a)
  if (open) {
    deps.show(open)
    return { ok: true, tab: open, opened: false }
  }
  if (a.ended || !deps.listed(a)) return { ok: false, code: 'agent_gone', error: null }
  if (deps.linkDown(core)) return { ok: false, code: NOT_LINKED, error: null }
  const tab = deps.open(a, reopenOpener(deps.resize, a.terminal, core))
  const problem = await deps.started(tab)
  if (!problem) return { ok: true, tab, opened: true }
  // The tab says nothing more than the panel would, and a tab left in an error is one more thing to close.
  await deps.drop(tab)
  return { ok: false, code: problemCode(problem), error: problem }
}

/** A program the agent started that still runs (agent-programs.ts `RunningProgram`). */
export interface Running {
  program: string
  terminal: string | null
}

/** What End acts on. */
export interface EndDeps<T> {
  linkDown(core: string | null): boolean
  listed(a: AgentRef): boolean
  tabOf(a: AgentRef): T | undefined
  /** Closes the tab as the person does (agent-programs.ts `closeTabByPerson`). */
  closeTab(tab: T): Promise<void>
  /** The programs the agent started that still run (`agent_programs`); none when the core cannot say. Rejects only
   *  when the command did not reach the core. */
  running(a: AgentRef): Promise<Running[]>
  /** Shows the programs question for an agent with no tab; its answer ends the agent (agent-programs.ts). False when
   *  another question is shown already. */
  ask(a: AgentRef, running: Running[]): boolean
  /** `terminal_close` of the agent's terminal with `tab: false`, and the person's answer about the programs. */
  close(a: AgentRef, programs: 'keep' | 'end' | null): Promise<void>
}

/**
 * Ends the agent's launch in its core as closing its tab does. Asks nothing itself except the programs question when
 * programs run; a confirmation before End, if the interface wants one, comes before this call.
 */
export async function endAgent<T>(deps: EndDeps<T>, a: AgentRef): Promise<EndOutcome> {
  const core = a.core ?? null
  const tab = deps.tabOf(a)
  if (tab) {
    await deps.closeTab(tab)
    return { outcome: 'tab' }
  }
  if (a.ended || !deps.listed(a)) return { outcome: 'failed', code: 'agent_gone', error: null }
  if (deps.linkDown(core)) return { outcome: 'failed', code: NOT_LINKED, error: null }
  try {
    const running = await deps.running(a)
    if (running.length) {
      if (!deps.ask(a, running)) return { outcome: 'failed', code: 'question_open', error: null }
      return { outcome: 'asked' }
    }
    await deps.close(a, null)
    return { outcome: 'ended' }
  } catch (e) {
    return { outcome: 'failed', code: problemCode(e), error: asProblem(e) }
  }
}
