// Runs src/agent-reopen.ts against a stand-in core and workspace (job-48yx): an agent that runs in its core with no tab
// (the window was closed and opened again) gets a tab again on its own terminal, sized to the tab, and can be ended
// without a tab, with the programs question when programs run. A core whose link is down and a launch that is gone come
// back as codes, and nothing is ended or left behind for them. Needs a Node that runs TypeScript files (22.18 or later).
import { endAgent, problemCode, reopenAgent } from '../src/agent-reopen.ts'

let failed = 0
const check = (ok, what) => {
  if (!ok) {
    failed++
    console.error(`FAIL: ${what}`)
  }
}

/** A core with agent launches by terminal; `linked` false refuses every command as the window does. */
function standInCore(id) {
  const core = { id, linked: true, down: false, launches: new Map(), sizes: new Map(), closes: [], programs: new Map(), attachRefused: null }
  const reach = (to) => {
    if (to !== id || !core.linked) throw { code: 'core_not_linked' }
  }
  core.resize = async (terminal, cols, rows, to) => {
    reach(to)
    if (!core.launches.has(terminal)) throw { code: 'terminal_not_found' }
    core.sizes.set(terminal, `${cols}x${rows}`)
  }
  core.close = async (terminal, to, programs) => {
    reach(to)
    core.closes.push({ terminal, programs })
    core.launches.delete(terminal)
  }
  return core
}

/** The page's workspace: tabs with a session that starts through the opener, as TerminalSession does. */
function standInPage(core) {
  const page = { tabs: [], shown: null, asked: null, dropped: [], closedTabs: [] }
  const agent = (terminal) => ({ terminal, core: core.id, cli: 'claude' })
  const common = {
    linkDown: (c) => c === core.id && core.down,
    listed: (a) => core.launches.has(a.terminal),
    tabOf: (a) => page.tabs.find((t) => t.terminal === a.terminal && t.core === (a.core ?? null)),
  }
  page.reopen = {
    ...common,
    show: (tab) => {
      page.shown = tab
    },
    open: (a, opener) => {
      const tab = { terminal: a.terminal, core: a.core ?? null, cli: a.cli, id: null, status: 'starting', error: null }
      // The view's size when the tab is drawn; the session subscribes after the opener (a refusal of the attach stands
      // for a subscribe that failed).
      tab.run = opener(120, 40).then(
        ({ id }) => {
          tab.id = id
          if (core.attachRefused) throw core.attachRefused
          tab.status = 'running'
        },
      ).catch((e) => {
        tab.status = 'error'
        tab.error = e
      })
      page.tabs.push(tab)
      page.shown = tab
      return tab
    },
    started: async (tab) => {
      await tab.run
      return tab.status === 'error' ? tab.error : null
    },
    drop: async (tab) => {
      page.tabs.splice(page.tabs.indexOf(tab), 1)
      page.dropped.push(tab)
    },
    resize: core.resize,
  }
  page.end = {
    ...common,
    closeTab: async (tab) => {
      page.closedTabs.push(tab)
      page.tabs.splice(page.tabs.indexOf(tab), 1)
    },
    running: async (a) => {
      if (!core.linked) throw { code: 'core_not_linked' }
      return core.programs.get(a.terminal) ?? []
    },
    ask: (a, running) => {
      if (page.asked) return false
      page.asked = { a, running }
      return true
    },
    close: (a, programs) => core.close(a.terminal, a.core ?? null, programs),
  }
  page.agent = agent
  return page
}

// Show: a tab again on the agent's own terminal, sized to the tab first; a second Show shows the same tab.
{
  const core = standInCore('ssh:jump')
  core.launches.set('t-1', 'conv-1')
  const page = standInPage(core)
  const r = await reopenAgent(page.reopen, page.agent('t-1'))
  check(r.ok && r.opened, `Show opens a tab: ${JSON.stringify(r)}`)
  check(page.tabs.length === 1 && page.tabs[0].id === 't-1' && page.tabs[0].status === 'running', 'the tab is attached to the agent terminal itself')
  check(core.sizes.get('t-1') === '120x40', 'the agent terminal is sized to the tab before it is shown')
  check(core.launches.has('t-1') && core.closes.length === 0, 'Show ends nothing')
  const again = await reopenAgent(page.reopen, page.agent('t-1'))
  check(again.ok && !again.opened && again.tab === page.tabs[0] && page.tabs.length === 1, 'a second Show shows the open tab')
}

// Show on a core whose link is down, and on a launch that is gone: a code, no tab, nothing ended.
{
  const core = standInCore('wss:op@jump:7443')
  core.launches.set('t-2', 'conv-2')
  const page = standInPage(core)
  core.down = true
  core.linked = false
  const r = await reopenAgent(page.reopen, page.agent('t-2'))
  check(!r.ok && r.code === 'core_not_linked' && page.tabs.length === 0, `link down: ${JSON.stringify(r)}`)
  // The page's list still has it, but the link is not yet marked down: the window's refusal of the resize says so.
  core.down = false
  const r2 = await reopenAgent(page.reopen, page.agent('t-2'))
  check(!r2.ok && r2.code === 'core_not_linked' && page.tabs.length === 0 && page.dropped.length === 1, `refused by the window: ${JSON.stringify(r2)}`)
  core.linked = true
  const gone = await reopenAgent(page.reopen, page.agent('t-none'))
  check(!gone.ok && gone.code === 'agent_gone' && page.tabs.length === 0, `not on the list: ${JSON.stringify(gone)}`)
  const ended = await reopenAgent(page.reopen, { ...page.agent('t-2'), ended: true })
  check(!ended.ok && ended.code === 'agent_gone', 'a view taken while the launch ends is gone')
  check(core.launches.has('t-2') && core.closes.length === 0, 'a failed Show ends nothing')
}

// The launch ended between the list and the click: the core no longer has the terminal.
{
  const core = standInCore('local')
  core.launches.set('t-3', 'conv-3')
  const page = standInPage(core)
  const listed = page.reopen.listed
  page.reopen.listed = () => true
  core.launches.delete('t-3')
  const r = await reopenAgent(page.reopen, page.agent('t-3'))
  check(!r.ok && r.code === 'agent_gone' && r.error?.code === 'terminal_not_found' && page.tabs.length === 0, `gone at the core: ${JSON.stringify(r)}`)
  page.reopen.listed = listed
  // The attach itself is refused after the terminal was sized: the tab goes, the terminal stays.
  core.launches.set('t-4', 'conv-4')
  core.attachRefused = { code: 'stream_refused' }
  const r2 = await reopenAgent(page.reopen, page.agent('t-4'))
  check(!r2.ok && r2.code === 'stream_refused' && page.tabs.length === 0 && page.dropped.at(-1).id === 't-4', `attach refused: ${JSON.stringify(r2)}`)
  check(core.launches.has('t-4') && core.closes.length === 0, 'a dropped tab does not end the agent')
}

// End without a tab: the launch ends in the core, recorded as the person's (`tab: false`).
{
  const core = standInCore('ssh:jump')
  core.launches.set('t-5', 'conv-5')
  const page = standInPage(core)
  const r = await endAgent(page.end, page.agent('t-5'))
  check(r.outcome === 'ended' && !core.launches.has('t-5'), `End ends the launch: ${JSON.stringify(r)}`)
  check(core.closes.length === 1 && core.closes[0].programs === null, 'one close, no programs answer')
}

// End with programs running: the question is shown, nothing ended yet; a second agent meanwhile is refused.
{
  const core = standInCore('ssh:jump')
  core.launches.set('t-6', 'conv-6')
  core.launches.set('t-7', 'conv-7')
  core.programs.set('t-6', [{ program: 'gimp', terminal: 'p1' }])
  core.programs.set('t-7', [{ program: 'xclock', terminal: 'p2' }])
  const page = standInPage(core)
  const r = await endAgent(page.end, page.agent('t-6'))
  check(r.outcome === 'asked' && page.asked?.a.terminal === 't-6' && core.launches.has('t-6') && core.closes.length === 0, `asked first: ${JSON.stringify(r)}`)
  const r2 = await endAgent(page.end, page.agent('t-7'))
  check(r2.outcome === 'failed' && r2.code === 'question_open' && core.launches.has('t-7'), `one question at a time: ${JSON.stringify(r2)}`)
}

// End of an agent that has a tab closes the tab as the person does; End with the link down or a gone launch: codes.
{
  const core = standInCore('ssh:jump')
  core.launches.set('t-8', 'conv-8')
  core.launches.set('t-9', 'conv-9')
  const page = standInPage(core)
  await reopenAgent(page.reopen, page.agent('t-8'))
  const r = await endAgent(page.end, page.agent('t-8'))
  check(r.outcome === 'tab' && page.closedTabs.length === 1 && page.tabs.length === 0, `an agent with a tab: ${JSON.stringify(r)}`)
  core.linked = false
  const r2 = await endAgent(page.end, page.agent('t-9'))
  check(r2.outcome === 'failed' && r2.code === 'core_not_linked' && core.launches.has('t-9'), `link down: ${JSON.stringify(r2)}`)
  core.linked = true
  const r3 = await endAgent(page.end, page.agent('t-none'))
  check(r3.outcome === 'failed' && r3.code === 'agent_gone', `gone: ${JSON.stringify(r3)}`)
}

check(problemCode({ code: 'terminal_not_found' }) === 'agent_gone' && problemCode({ code: 'x' }) === 'x' && problemCode('boom') === 'failed', 'error codes')

if (failed) {
  console.error(`check-agent-reopen: ${failed} failed`)
  process.exit(1)
}
console.log('check-agent-reopen: ok')
