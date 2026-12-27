// The window self-test's case of the view Issues (job-37e2), kept apart from selftest.ts, which only dispatches to it.
// Started with the stored login, free (no model call, no container), with the stand-in Claude Code of tests/window/stand-in
// as the agent (selftest-scope-kit.ts). It drives the real window, the real core and the bundled `bd`:
//   1. The person makes a workspace with a system and a host in it, and a second system in no workspace.
//   2. "New issue" with a system and a host: the view lists it, and so do the pages of the system and of the host. Its text
//      holds HTML and an address: both are shown as they were typed, and nothing of them becomes an element.
//   3. A comment, closing with a reason (an empty one is refused), opening it again.
//   4. An issue that an agent makes with its tool `bd` appears in the open view without a refresh and is marked with the agent.
//   5. The filters by system and by host.
//   6. The edit form: what it holds, the host and the text changed and saved, only what the person changed (an agent changed the
//      priority meanwhile), an empty title refused, Cancel.
//   7. The tree: an issue made inside another from its page, one that waits for it, and the keys that fold, unfold and open.
//   8. "Give to an agent": the start proposes the workspace of the issue's system although no start was made there; the
//      agent's first prompt names the issue and holds nothing of its text; the agent reads and claims it, and the open view
//      shows that.
// Each step compares the page with what the core answers; the script reads the audit log afterwards.
import { agentOf } from './services'
import { app } from './state'
import { issuesApi, type IssueRow } from './issues-api'
import { byId, choose, fill, item, scopeSteps, shown, sleep, textOf, visible, type CallResult, type ScopeKit } from './selftest-scope-kit'
import { pressInRowMenu, pressTool } from './selftest-menu'
import { closeTab } from './workspace'
import { lastStarted } from './workspace-scope'

const SYSTEM = { one: 'Selftest orders', two: 'Selftest archive' }
const PREFIX = { one: 'isorder', two: 'isarch' }
const HOST = 'orders-01.example.invalid'
const TITLE = 'Renew the certificate <b id="issue-html-title">of the shop</b>'
const TEXT = [
  'State: it ends soon.',
  '<b id="issue-html-proof">bold</b> <img src="x" id="issue-html-img" onerror="window.issueHtmlRan = true"> <a href="https://issue.example.invalid/a">a link</a>',
  '[markdown](https://issue.example.invalid/b) and https://issue.example.invalid/c',
].join('\n')
const COMMENT = 'Selftest comment: asked the owner.'
const REASON = 'Selftest reason: renewed.'
const EDITED = 'Renew the certificate of the shop and of the mail'
const INSIDE = 'Order the certificate'
const WAITS = 'Install the certificate'

export async function issuesCase(k: ScopeKit): Promise<void> {
  const { step, call, waitFor, waitForAsync } = k
  const s = scopeSteps(k)
  const id = { workspace: '', one: '', two: '', host: '', issue: '', agents: '', child: '', waits: '' }
  k.report.issues = id
  let workdir = ''

  const ok = (r: CallResult, what: string): string => {
    if (r.is_error) throw new Error(`${what} failed: ${r.text.slice(0, 400)}`)
    return r.text
  }
  const target = (system: string) => ({ kind: 'system' as const, id: system })
  const detail = () => byId('issue-detail')
  const rows = () => [...document.querySelectorAll<HTMLElement>('[data-testid=issues-list] [data-testid=issue-row]')].filter(shown)
  const rowIds = () => rows().map((r) => r.dataset.id!).sort().join()
  /** The signed-in person as the window names them: the account's id is for the records, not for a reader. */
  const namesMe = (text: string, where: string) => {
    const a = app.state?.account
    if (!a?.name) throw new Error('the test account has no name')
    if (!text.includes(a.name) || text.includes(a.id)) throw new Error(`${where} reads "${text}", the account is ${a.name}`)
  }
  const status = (want: string) => waitFor(`the issue to be ${want}`, () => detail()?.dataset.status === want, 15000)
  /** The list, in place of the issue: this window is too narrow for both. */
  const toList = async () => {
    const back = byId('issue-back')
    if (shown(back)) back.click()
    await waitFor('the list', () => visible('issues-list') ?? visible('issues-look-all'), 5000)
  }
  const openIssue = async (issue: string) => {
    if (detail()?.dataset.id !== issue || !shown(detail())) {
      await toList()
      ;(await waitFor('the issue in the list', () => rows().find((r) => r.dataset.id === issue), 10000)).click()
    }
    await waitFor('the issue beside the list', () => detail()?.dataset.id === issue && detail()?.dataset.status && shown(detail()), 15000)
  }
  /** No element may have come out of a text. */
  const onlyText = (where: string) => {
    if (document.querySelector('#issue-html-title, #issue-html-proof, #issue-html-img, a[href*="issue.example.invalid"]')) throw new Error(`${where}: the text of the issue became an element`)
    if ((window as unknown as { issueHtmlRan?: boolean }).issueHtmlRan) throw new Error(`${where}: a script of the issue's text ran`)
  }

  await step('the workspace opens; a workspace with a system and a host, and a system in none', async () => {
    await k.workspaceOpens()
    workdir = await k.workdir()
    await s.openView('kb')
    // With an empty registry the Systems view has no head buttons: the first host brings them.
    id.host = (await s.addHost(HOST, {})).host_id
    ;(await waitFor('the way to the first workspace', () => visible('kb-workspaces'), 10000)).click()
    await waitFor('the form of the first workspace', () => byId('workspaces-dialog')?.dataset.step === 'form', 5000)
    id.workspace = await s.addWorkspace('Client orders')
    byId('workspaces-close')!.click()
    await waitFor('the dialog to close', () => !byId('workspaces-dialog'), 5000)
    id.one = await s.addSystem(SYSTEM.one, PREFIX.one, id.workspace)
    id.two = await s.addSystem(SYSTEM.two, PREFIX.two, '')
    await s.showPage('host', id.host)
    ;(await waitFor('the button to choose a system', () => visible('kb-choose-system'), 5000)).click()
    await waitFor('the question', () => byId('host-dialog'), 5000)
    await waitFor('the answer of the server', () => !['', 'looking'].includes(byId('host-dialog')?.dataset.lookup ?? ''), 20000)
    // The lookup may be known before the workstation's own systems are read (a host that waits brings its answer along):
    // the choices appear when they are.
    ;(await waitFor('the choice of an existing system', () => byId('host-choice-existing'), 10000)).click()
    choose('host-system-existing', id.one)
    byId('host-submit')!.click()
    await waitFor('the question to close', () => !byId('host-dialog'), 10000)
    return `${SYSTEM.one} with ${HOST}; ${SYSTEM.two}`
  })

  await step('"New issue" in the empty view: the title is required; the issue is stored with its system and host', async () => {
    document.body.dispatchEvent(new KeyboardEvent('keydown', { code: 'KeyI', key: 'I', ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true }))
    await waitFor('the view Issues', () => visible('issues-view'), 5000)
    await waitFor('the empty view', () => visible('issues-none'), 30000)
    visible('issue-new')!.click()
    await waitFor('the form', () => byId('issue-form'), 5000)
    choose('issue-form-target', `system:${id.one}`)
    byId('issue-form-save')!.click()
    await waitFor('the missing title at its field', () => byId('issue-form-title-error'), 5000)
    fill('issue-form-title', TITLE)
    await waitFor('the host of the system in the list', () => [...(byId('issue-form-host') as HTMLSelectElement).options].some((o) => o.value === id.host), 5000)
    choose('issue-form-host', id.host)
    fill('issue-form-description', TEXT)
    choose('issue-form-priority', '1')
    byId('issue-form-save')!.click()
    await waitFor('the form to close', () => {
      if (byId('issue-form-problem')) throw new Error(textOf(byId('issue-form-problem')))
      return !byId('issue-form')
    }, 30000)
    const core = (await issuesApi.list({ status: 'all' })).issues
    const made = core[0]
    if (core.length !== 1 || !made || made.title !== TITLE || made.target.id !== id.one || made.host?.host_id !== id.host || made.priority !== 1 || made.created_by?.kind !== 'person') throw new Error(`the core holds ${JSON.stringify(core).slice(0, 500)}`)
    if (!made.id.startsWith(`${PREFIX.one}-`)) throw new Error(`the issue is named ${made.id}`)
    id.issue = made.id
    return `${made.id}, made by ${made.created_by.name}`
  })

  await step('its page shows the HTML and the addresses as plain text', async () => {
    await openIssue(id.issue)
    if (byId('issue-detail-title')?.textContent?.trim() !== TITLE) throw new Error(`the title reads "${byId('issue-detail-title')?.textContent}"`)
    const text = byId('issue-description')?.querySelector('.issue-text-block')
    if (text?.textContent !== TEXT) throw new Error(`the text reads "${text?.textContent}"`)
    if (text.children.length || detail()!.querySelector('.issue-text-block a, .issue-text-block img, .issue-text-block b')) throw new Error('there are elements in the text')
    onlyText('the page of the issue')
    if (byId('issue-made')?.dataset.kind !== 'person') throw new Error('the issue is not shown as made by a person')
    namesMe(textOf(byId('issue-made')), 'the line about who made it')
    return 'the same characters, no element'
  })

  await step('the pages of the system and of the host list it', async () => {
    const part = () => byId('kb-issues')
    for (const [kind, of] of [['system', id.one], ['host', id.host]] as const) {
      await s.showPage(kind, of)
      const row = await waitFor(`the issue on the page of the ${kind}`, () => (part()?.dataset.count === '1' ? part()!.querySelector<HTMLElement>(`[data-testid=kb-issue][data-id="${id.issue}"]`) : null), 20000)
      if (!textOf(row).includes(TITLE)) throw new Error(`the row reads "${textOf(row)}"`)
      onlyText(`the page of the ${kind}`)
    }
    await s.showPage('system', id.two)
    await waitFor('no issue on the page of the other system', () => part()?.dataset.count === '0' && byId('kb-issues-none'), 20000)
    await s.showPage('host', id.host)
    ;(await waitFor('the issue on the page of the host', () => item('kb-issue', id.issue), 20000)).click()
    await waitFor('the issue in the view Issues', () => visible('issues-view') && detail()?.dataset.id === id.issue, 10000)
    return 'one on each of the two pages, none on the other system\'s'
  })

  await step('a comment is added and shown with the person\'s name', async () => {
    await openIssue(id.issue)
    fill('issue-comment', COMMENT)
    byId('issue-comment-add')!.click()
    const shownComment = await waitFor('the comment', () => document.querySelector<HTMLElement>('[data-testid=issue-comment-item]'), 20000)
    if (!textOf(shownComment).includes(COMMENT) || shownComment.dataset.kind !== 'person') throw new Error(`the comment reads "${textOf(shownComment)}"`)
    namesMe(textOf(shownComment), 'the comment')
    const core = await issuesApi.show(target(id.one), id.issue)
    if (core.comments.length !== 1 || core.comments[0]!.text.trim() !== COMMENT || core.comments[0]!.author.kind !== 'person') throw new Error(`the core holds ${JSON.stringify(core.comments)}`)
    if ((byId('issue-comment') as HTMLTextAreaElement).value) throw new Error('the field was not cleared')
    return textOf(shownComment)
  })

  await step('closing asks for a reason; a closed issue leaves the open list, and "Open again" brings it back', async () => {
    byId('issue-close-open')!.click()
    await waitFor('the question for the reason', () => byId('issue-closing'), 5000)
    byId('issue-closing-ok')!.click()
    await waitFor('the missing reason at its field', () => byId('issue-close-reason-error'), 5000)
    if ((await issuesApi.show(target(id.one), id.issue)).status === 'closed') throw new Error('the issue was closed without a reason')
    fill('issue-close-reason-input', REASON)
    byId('issue-closing-ok')!.click()
    await waitFor('the question to close', () => !byId('issue-closing'), 20000)
    await status('closed')
    if (!textOf(byId('issue-closed-because')).includes(REASON)) throw new Error('the reason is not shown')
    const closed = await issuesApi.show(target(id.one), id.issue)
    if (closed.status !== 'closed' || closed.close_reason !== REASON) throw new Error(`the core says ${closed.status}: ${closed.close_reason}`)
    await toList()
    byId('issues-look-open')!.click()
    await waitFor('the open list without it', () => byId('issues-view')?.dataset.look === 'open' && !rows().length, 10000)
    byId('issues-look-all')!.click()
    await waitFor('"All" with it', () => rowIds() === id.issue, 10000)
    await openIssue(id.issue)
    byId('issue-reopen')!.click()
    await status('open')
    if ((await issuesApi.show(target(id.one), id.issue)).status !== 'open') throw new Error('the core did not open it again')
    await toList()
    byId('issues-look-open')!.click()
    await waitFor('the open list with it', () => rowIds() === id.issue, 10000)
    return REASON
  })

  await step('an issue an agent makes with `bd` appears in the open view by itself, marked with the agent', async () => {
    const made = ok(await call('bd', { system: PREFIX.two, args: ['create', `--title=${TITLE} by an agent`, `--description=${TEXT}`, '--type=bug', '--priority=0'] }), 'bd create')
    const row = await waitFor('the agent\'s issue in the list', () => rows().find((r) => r.dataset.id!.startsWith(`${PREFIX.two}-`)), 20000)
    id.agents = row.dataset.id!
    if (!made.includes(id.agents)) throw new Error(`bd answered ${made.slice(0, 200)}, the list shows ${id.agents}`)
    const mark = row.querySelector('[data-testid=issue-by-agent]')
    if (!mark) throw new Error(`the row has no mark of the agent: "${textOf(row)}"`)
    if (rows().find((r) => r.dataset.id === id.issue)?.querySelector('[data-testid=issue-by-agent]')) throw new Error('the person\'s issue is marked as an agent\'s')
    await openIssue(id.agents)
    if (byId('issue-made')?.dataset.kind !== 'agent') throw new Error('its page does not say that an agent made it')
    if (byId('issue-description')?.querySelector('.issue-text-block')?.textContent !== TEXT) throw new Error(`the agent's text reads "${textOf(byId('issue-description'))}"`)
    onlyText('the agent\'s issue')
    return `"${textOf(mark)}"; ${textOf(byId('issue-made'))}`
  })

  await step('the filters by system and by host', async () => {
    const both = [id.issue, id.agents].sort().join()
    await toList()
    const expect = async (what: string, want: string) =>
      waitFor(`${what}`, () => rowIds() === want, 10000).catch(() => {
        throw new Error(`${what}: the list shows "${rowIds()}", expected "${want}"`)
      })
    await expect('no filter', both)
    choose('issues-filter-target', `system:${id.two}`)
    await expect('the second system', id.agents)
    choose('issues-filter-target', `system:${id.one}`)
    await expect('the first system', id.issue)
    choose('issues-filter-target', '')
    choose('issues-filter-host', id.host)
    await expect('the host', id.issue)
    choose('issues-filter-host', 'none')
    await expect('no host', id.agents)
    byId('issues-filter-clear')!.click()
    await expect('the filters cleared', both)
    const core = async (q: Parameters<typeof issuesApi.list>[0]) => (await issuesApi.list(q)).issues.map((i: IssueRow) => i.id).join()
    if ((await core({ target: target(id.two) })) !== id.agents || (await core({ host: id.host })) !== id.issue) throw new Error('the core narrows another way')
    return 'two by system, two by host'
  })

  await step('"Edit" holds what is stored; an empty title is refused; only what the person changed is sent, and Cancel keeps nothing', async () => {
    await openIssue(id.issue)
    const value = (testid: string) => (byId(testid) as HTMLInputElement | HTMLSelectElement | null)?.value
    const edit = async () => {
      byId('issue-edit')!.click()
      await waitFor('the form', () => byId('issue-form')?.dataset.edit === 'true', 5000)
    }
    const saved = async () => {
      byId('issue-form-save')!.click()
      await waitFor('the form to close', () => {
        if (byId('issue-form-problem')) throw new Error(textOf(byId('issue-form-problem')))
        return !byId('issue-form')
      }, 30000)
    }
    await edit()
    const held = [value('issue-form-title'), value('issue-form-description'), value('issue-form-host'), value('issue-form-priority'), value('issue-form-type')]
    if (JSON.stringify(held) !== JSON.stringify([TITLE, TEXT, id.host, '1', 'task'])) throw new Error(`the form holds ${JSON.stringify(held)}`)
    if (byId('issue-form-target')) throw new Error('the form offers to move the issue to another system')
    fill('issue-form-title', '  ')
    byId('issue-form-save')!.click()
    await waitFor('the missing title at its field', () => byId('issue-form-title-error'), 5000)
    fill('issue-form-title', EDITED)
    // Meanwhile an agent changes the priority, which the form still shows as it was.
    ok(await call('bd', { system: PREFIX.one, args: ['update', id.issue, '--priority=3'] }), 'bd update')
    await saved()
    const core = await waitForAsync('the new title in the core', async () => {
      const now = await issuesApi.show(target(id.one), id.issue)
      return now.title === EDITED ? now : null
    }, 15000)
    if (core.priority !== 3 || core.description !== TEXT || core.host?.host_id !== id.host) throw new Error(`the core holds priority ${core.priority}, host ${core.host?.host_id}, text ${JSON.stringify(core.description)}`)
    await waitFor('the new title on the page', () => byId('issue-detail-title')?.textContent?.trim() === EDITED, 15000)
    await edit()
    if (value('issue-form-priority') !== '3') throw new Error(`the form shows the priority ${value('issue-form-priority')}`)
    choose('issue-form-host', '')
    choose('issue-form-type', 'bug')
    fill('issue-form-description', '')
    await saved()
    await waitForAsync('the change in the core', async () => {
      const now = await issuesApi.show(target(id.one), id.issue)
      return !now.host && now.issue_type === 'bug' && !now.description
    }, 15000)
    await waitFor('the page without a text and a host', () => byId('issue-no-text') && !byId('issue-host'), 15000)
    await edit()
    fill('issue-form-title', 'Not to be kept')
    byId('issue-form-cancel')!.click()
    await waitFor('the form to close', () => !byId('issue-form'), 5000)
    await edit()
    if (value('issue-form-title') !== EDITED) throw new Error('the cancelled text came back')
    // As it was, for the steps that follow.
    fill('issue-form-title', TITLE)
    fill('issue-form-description', TEXT)
    choose('issue-form-host', id.host)
    await saved()
    await waitFor('the first title on the page', () => byId('issue-detail-title')?.textContent?.trim() === TITLE, 15000)
    return 'title, text, host and type; the agent\'s priority stayed'
  })

  await step('the tree shows an issue inside another and one that waits; the keys and the arrow fold, unfold and open', async () => {
    await openIssue(id.issue)
    pressInRowMenu(detail(), 'issue-add-inside')
    await waitFor('the form', () => byId('issue-form'), 5000)
    fill('issue-form-title', INSIDE)
    byId('issue-form-save')!.click()
    await waitFor('the form to close', () => {
      if (byId('issue-form-problem')) throw new Error(textOf(byId('issue-form-problem')))
      return !byId('issue-form')
    }, 30000)
    id.child = (await waitForAsync('the issue inside', async () => (await issuesApi.list({ status: 'all' })).issues.find((i) => i.title === INSIDE), 15000)).id
    ok(await call('bd', { system: PREFIX.one, args: ['create', `--title=${WAITS}`, '--type=task', '--priority=2'] }), 'bd create')
    id.waits = (await waitForAsync('the issue that waits', async () => (await issuesApi.list({ status: 'all' })).issues.find((i) => i.title === WAITS), 15000)).id
    ok(await call('bd', { system: PREFIX.one, args: ['dep', 'add', id.waits, id.child] }), 'bd dep add')
    await toList()
    byId('issues-look-tree')!.click()
    const nodes = () => [...document.querySelectorAll<HTMLElement>('[data-testid=issues-tree] [role=treeitem]')].filter(shown).map((n) => `${n.dataset.id}@${n.getAttribute('aria-level')}${n.dataset.waits ? 'w' : ''}`)
    const expect = (what: string, ...want: string[]) =>
      waitFor(what, () => [...nodes()].sort().join() === [...want].sort().join(), 15000).catch(() => {
        throw new Error(`${what}: the tree shows ${nodes().join(', ')}, expected ${want.join(', ')}`)
      })
    const whole = [`${id.issue}@1`, `${id.child}@2`, `${id.waits}@3w`, `${id.agents}@1`]
    await expect('the whole tree', ...whole)
    const order = nodes()
    if (order.indexOf(whole[1]!) !== order.indexOf(whole[0]!) + 1 || order.indexOf(whole[2]!) !== order.indexOf(whole[1]!) + 1) throw new Error(`the tree is in the order ${order.join(', ')}`)
    const node = (issue: string) => document.querySelector<HTMLElement>(`[data-testid=issues-tree] [role=treeitem][data-id="${issue}"]`)!
    const key = async (name: string) => {
      ;(document.activeElement as HTMLElement).dispatchEvent(new KeyboardEvent('keydown', { key: name, bubbles: true, cancelable: true }))
      await sleep(100)
    }
    const at = (issue: string) => waitFor(`the keyboard on ${issue}`, () => document.activeElement === node(issue), 3000)
    node(id.issue).focus()
    await at(id.issue)
    if (node(id.issue).getAttribute('aria-expanded') !== 'true' || node(id.agents).hasAttribute('aria-expanded')) throw new Error('the tree does not say what can be unfolded')
    await key('ArrowLeft')
    await expect('the first issue folded', `${id.issue}@1`, `${id.agents}@1`)
    if (node(id.issue).getAttribute('aria-expanded') !== 'false') throw new Error('the folded issue is not said to be folded')
    await key('ArrowRight')
    await expect('unfolded again', ...whole)
    await key('ArrowRight')
    await at(id.child)
    await key('ArrowDown')
    await at(id.waits)
    await key('ArrowLeft')
    await at(id.child)
    node(id.child).querySelector<HTMLElement>('.issue-fold')!.click()
    await expect('the issue inside folded with its arrow', `${id.issue}@1`, `${id.child}@2`, `${id.agents}@1`)
    if (shown(detail()) && detail()?.dataset.id === id.child) throw new Error('the arrow opened the issue')
    node(id.child).querySelector<HTMLElement>('.issue-fold')!.click()
    await expect('the whole tree again', ...whole)
    node(id.child).focus()
    await key('Enter')
    await waitFor('the issue inside on its page', () => detail()?.dataset.id === id.child && detail()?.dataset.status && shown(detail()), 15000)
    if (detail()!.querySelectorAll(`[data-testid=issue-dep][data-id="${id.issue}"]`).length !== 1 || !detail()!.querySelector(`[data-testid=issue-dep][data-id="${id.waits}"]`)) throw new Error('its page does not name the issue it is in and the one that waits for it')
    onlyText('the tree')
    await toList()
    byId('issues-look-open')!.click()
    await waitFor('the open list', () => byId('issues-view')?.dataset.look === 'open', 5000)
    return order.join(', ')
  })

  await step('"Give to an agent" starts the agent in the workspace of the issue\'s system, with the issue as its first task', async () => {
    await openIssue(id.issue)
    // The proposal must come from the issue, not from the last start or the view's filter.
    if (lastStarted() === id.workspace) throw new Error('the last start was already in the workspace of the issue')
    if ((document.querySelector<HTMLElement>('[data-testid=workspace-filter][data-view=issues]')?.dataset.workspace ?? 'all') !== 'all') throw new Error('the filter of Issues does not stand at All')
    byId('issue-give')!.click()
    await waitFor('the form', () => byId('agent-start'), 5000)
    if (byId('agent-issue')?.dataset.id !== id.issue) throw new Error('the form does not name the issue')
    await waitFor('the workspace of the system proposed', () => (byId('agent-workspace') as HTMLSelectElement | null)?.value === id.workspace, 10000)
    if (byId('agent-workspace-issue')) throw new Error('the form says that the issue cannot be read there')
    const tab = await s.submitAgent(`${workdir}/a`)
    const view = agentOf(tab.session.id)
    if (view?.workspace?.id !== id.workspace) throw new Error(`the launch is in ${JSON.stringify(view?.workspace)}`)
    const prompt = await waitFor('the first prompt', () => s.printed(tab, 'PARTNERIT-PROMPT:'), 10000)
    for (const w of [id.issue, PREFIX.one, 'update', '--claim']) if (!prompt.includes(w)) throw new Error(`the prompt does not say ${w}: ${prompt}`)
    for (const w of ['Renew', 'issue-html', 'ends soon', COMMENT]) if (prompt.includes(w)) throw new Error(`the text of the issue is in the prompt: ${prompt}`)
    // What the prompt says to do, done by the agent through its own tools.
    const read = ok(await s.agentCall(tab, 'bd', { system: PREFIX.one, args: ['show', id.issue] }), 'bd show')
    if (!read.includes('ends soon')) throw new Error(`bd show answered ${read.slice(0, 300)}`)
    pressTool('issues-entry')
    await waitFor('the view Issues', () => visible('issues-view'), 5000)
    await openIssue(id.issue)
    await status('open')
    ok(await s.agentCall(tab, 'bd', { system: PREFIX.one, args: ['update', '--claim', id.issue] }), 'bd update --claim')
    await status('in_progress')
    const other = await s.agentCall(tab, 'bd', { system: PREFIX.two, args: ['list'] })
    if (!other.is_error) throw new Error('the agent reads the issues of a system outside its workspace')
    await s.closeView('issues')
    await closeTab(tab.key)
    await waitForAsync('the launch to end', async () => !agentOf(tab.session.id), 10000)
    k.report.issues_conversation = view.conversation
    return prompt.split('\n')[0]
  })
}
