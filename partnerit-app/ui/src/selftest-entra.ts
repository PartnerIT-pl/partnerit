// The window self-test's entra case (job-eblc): the Microsoft sign-in view of an RDP connection (src-tauri/src/entra_view.rs) with
// the real WebView, against a fake authority at 127.0.0.1 in the window's process; nothing goes to Microsoft. Free (no
// agent, no container). The question is put on the core's list by the test-only `selftest_entra_ask`, so no core waits for the
// answer; the way of the answer over a link is tested in src-tauri/src/entra_view/tests.rs.
//   - the view opens titled with the computer and the host of the page; its page signs in by itself, the redirect is
//     caught, the view closes and the token is fetched; once for a form that ends in the server's 302, once for a page whose
//     script goes to the redirect address, the two ways Microsoft's pages end;
//   - the page of the application learns the states only, and cannot answer the question with a text;
//   - the system browser takes over from the view: the window opens nothing (the test takes the browser's place), its first page
//     is PartnerIT's own and leads to Microsoft's, the window refuses a wrong address and goes on with the right one;
//   - a question with another computer than the page showed starts neither way;
//   - a view that waits for the person closes with rdp_entra_cancel (the question stays) and when its question goes.
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import type { RdpPromptsView } from './api'

/** What selftest.ts lends the case. */
export interface EntraKit {
  step: (name: string, fn: () => Promise<string | void>) => Promise<void>
  waitFor: <T>(what: string, fn: () => T | undefined | false | null, ms?: number) => Promise<T>
  waitForAsync: <T>(what: string, fn: () => Promise<T | undefined | false | null>, ms?: number) => Promise<T>
  report: Record<string, unknown>
  workspaceOpens: () => Promise<string>
}

interface Seen {
  titles: string[]
  answer: string | null
}

export async function entraCase(k: EntraKit): Promise<void> {
  const { step, waitFor, waitForAsync } = k
  let states: string[] = []
  const off = await listen<{ core: string; id: number; state: string }>('rdp-entra', (e) => states.push(e.payload.state))
  const seen = () => invoke<Seen>('selftest_entra_seen')
  const ask = (page: 'stays' | 'post' | 'script' | null) => invoke<number>('selftest_entra_ask', { page })
  /** The question as a page has it. */
  const shown = async (id: number) => (await invoke<RdpPromptsView>('rdp_prompts_pending')).questions.find((q) => q.id === id)
  const signIn = async (id: number) => invoke('rdp_entra_sign_in', { id, shown: await shown(id) })
  const until = (state: string) =>
    waitFor(`the state ${state}`, () => {
      if (states.includes(state)) return true
      if (states.includes('closed')) throw new Error(`the view closed before the state ${state}: ${states.join()}`)
      return false
    }, 30000)
  const noView = () => waitForAsync('the view to be gone', async () => (await seen()).titles.length === 0, 20000)
  const view = () => waitForAsync('the view to name the computer and the host', async () => (await seen()).titles.find((t) => t.includes('srv01') && t.includes('127.0.0.1')), 20000)

  await step('the workspace opens', async () => void (await k.workspaceOpens()))

  for (const page of ['post', 'script'] as const) await step(`the Microsoft sign-in opens a view, catches the redirect of a ${page === 'post' ? 'form and its 302' : 'script'} and gets the token`, async () => {
    states = []
    const id = await ask(page)
    await signIn(id)
    await until('open')
    const title = await view()
    await until('finishing')
    await noView()
    await until('closed')
    const { answer } = await seen()
    if (answer !== 'signed_in') throw new Error(`the answer was ${answer}`)
    if (states.join() !== 'open,finishing,closed') throw new Error(`the states were ${states.join()}`)
    k.report.entra_title = title
    return title
  })

  await step('the system browser takes over from the view, and the pasted address gives the token', async () => {
    states = []
    const id = await ask('stays')
    await signIn(id)
    await until('open')
    await view()
    await invoke('rdp_entra_browser', { id, shown: await shown(id), page: { lang: 'en', texts: { readyTitle: 'Sign in' } } })
    await until('browser')
    await noView()
    const page = await invoke<string>('rdp_entra_address', { id })
    const { first, opened, ended } = await invoke<{ first: string; opened: string; ended: string }>('selftest_entra_browse')
    if (!/^http:\/\/127\.0\.0\.1:\d+\/[\w-]{22,}\/$/.test(first)) throw new Error("the browser did not start from PartnerIT's page")
    // The page puts the account back at the end, so the order of the parameters differs.
    const parts = (url: string) => url.split(/[?&]/).sort().join()
    if (parts(opened) !== parts(page)) throw new Error("PartnerIT's page leads to another address than the one for copying")
    const refused = await invoke('rdp_entra_paste', { id, address: opened }).then(
      () => 'taken',
      (e: { code?: string }) => e.code,
    )
    if (refused !== 'entra_paste_not_the_address') throw new Error(`the address of the first page: ${refused}`)
    await invoke('rdp_entra_paste', { id, address: ` ${ended}\n` })
    await until('closed')
    const { answer } = await seen()
    if (answer !== 'signed_in') throw new Error(`the answer was ${answer}`)
    if (states.join() !== 'open,browser,finishing,closed') throw new Error(`the states were ${states.join()}`)
  })

  await step('a question that is not the one the person read opens nothing', async () => {
    states = []
    const id = await ask('stays')
    const other = { ...(await shown(id)), device_name: 'srv02' }
    for (const start of [() => invoke('rdp_entra_sign_in', { id, shown: other }), () => invoke('rdp_entra_browser', { id, shown: other })]) {
      const code = await start().then(
        () => 'opened',
        (e: { code?: string }) => e.code,
      )
      if (code !== 'entra_question_changed') throw new Error(`a changed question: ${code}`)
    }
    if (states.length || (await seen()).titles.length) throw new Error('a sign-in started')
  })

  await step('rdp_entra_cancel closes the view and leaves the question; the end of the question closes it too', async () => {
    for (const end of ['cancel', 'question']) {
      states = []
      const id = await ask('stays')
      await signIn(id)
      await until('open')
      await view()
      await signIn(id)
      if ((await seen()).titles.length !== 1) throw new Error('a second call opened a second view')
      if (end === 'cancel') await invoke('rdp_entra_cancel', { id })
      else await ask(null)
      await until('closed')
      await noView()
      if (states.join() !== 'open,closed') throw new Error(`${end}: the states were ${states.join()}`)
    }
  })

  await ask(null)
  off()
}
