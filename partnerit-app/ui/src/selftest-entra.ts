// The window self-test's entra case (job-eblc): the Microsoft sign-in view of an RDP connection (src-tauri/src/entra_view.rs) with
// the real WebView, against a fake authority at 127.0.0.1 in the window's process; nothing goes to Microsoft. Free (no
// agent, no container). The question is put on the core's list by the test-only `selftest_entra_ask`, so no core waits for the
// answer; the way of the answer over a link is tested in src-tauri/src/entra_view/tests.rs.
//   - the view opens titled with the computer and the host of the page; its page signs in by itself, the redirect is
//     caught, the view closes and the token is fetched; once for a form that ends in the server's 302, once for a page whose
//     script goes to the redirect address, the two ways Microsoft's pages end;
//   - the page of the application learns the states only, and cannot answer the question with a text;
//   - a view that waits for the person closes with rdp_entra_cancel (the question stays) and when its question goes.
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'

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
    await invoke('rdp_entra_sign_in', { id })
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

  await step('rdp_entra_cancel closes the view and leaves the question; the end of the question closes it too', async () => {
    for (const end of ['cancel', 'question']) {
      states = []
      const id = await ask('stays')
      await invoke('rdp_entra_sign_in', { id })
      await until('open')
      await view()
      await invoke('rdp_entra_sign_in', { id })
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
