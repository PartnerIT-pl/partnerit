// The questions of `ssh` while the window links a core over SSH (src-tauri/src/ssh_link.rs): the jumphost's host key,
// the password, a key's passphrase, the server's own questions, a confirmation. They come as events on every screen:
// the starting screen, the registration of a core, and the workspace while a broken link is linked again.
//
// - `ssh-link-prompt` `{id, kind, text, fingerprint, purpose, yes_no}` adds a question (SshLinkPromptDialog.vue shows the
//   first); `ssh-link-prompt-withdrawn` `{id}` takes it away (ssh stopped asking: the login ended or gave up);
//   `ssh_link_prompts_open` lists the questions open now, read once after subscribing so a question asked before the
//   page listened is not lost.
// - `ssh-link-notice` `{kind, text}` is information only (a security key waiting for a touch). It has no id and no
//   withdrawal, so the page keeps the latest one while the link is being made and forgets it when the link's state
//   changes, when a question comes, or after the time ssh's questions wait (ssh_link.rs `ASK_TIME_LIMIT`).
//
// The question's text is ssh's own English text and public. A typed answer never comes here: the dialog reads it from
// its field, sends it with `ssh_link_prompt_answer` and empties the field.
import { noteDeadline } from './question-deadlines'
import { listen } from '@tauri-apps/api/event'
import { reactive, watch } from 'vue'
import { linkApi, type SshLinkNotice, type SshLinkQuestion } from './api'
import { app } from './state'

/** How long a notice is shown at most: the time ssh's questions wait for the person in the window. */
const NOTICE_MS = 120_000

export const sshLink = reactive({
  /** The open questions, oldest first. */
  questions: [] as SshLinkQuestion[],
  /** The latest notice of ssh while a link is being made, or null. */
  notice: null as SshLinkNotice | null,
})

let noticeTimer = 0

/** Forgets the notice (the link's state changed, a question came, or a registration ended). */
export function clearSshLinkNotice(): void {
  window.clearTimeout(noticeTimer)
  noticeTimer = 0
  sshLink.notice = null
}

/** Whether ssh is asking the person something for a link now: the other questions of the window wait meanwhile. */
export const linkAsking = (): boolean => sshLink.questions.length > 0

function add(q: SshLinkQuestion): void {
  noteDeadline('sshlink', '', q)
  if (!sshLink.questions.some((x) => x.id === q.id)) sshLink.questions.push(q)
  clearSshLinkNotice()
}

/** Subscribes to ssh's questions and notices, then reads the questions already open. */
export async function initSshLink(): Promise<void> {
  await listen<SshLinkQuestion>('ssh-link-prompt', (e) => add(e.payload))
  await listen<{ id: number }>('ssh-link-prompt-withdrawn', (e) => {
    sshLink.questions = sshLink.questions.filter((q) => q.id !== e.payload.id)
  })
  await listen<SshLinkNotice>('ssh-link-notice', (e) => {
    window.clearTimeout(noticeTimer)
    sshLink.notice = { core: e.payload.core, kind: e.payload.kind, text: e.payload.text }
    noticeTimer = window.setTimeout(clearSshLinkNotice, NOTICE_MS)
  })
  // The link's state changed (linked, failed, another try): a notice of the attempt before is no longer true. The first
  // read of the application's state is not a change: a notice that came before it stays.
  watch(
    () => [app.state?.core?.state, app.state?.core?.state === 'failed' ? app.state.core.reconnect?.attempt : undefined],
    (_now, before) => {
      if (before[0] !== undefined) clearSshLinkNotice()
    },
  )
  for (const q of await linkApi.sshPromptsOpen()) add(q)
}

/** Takes a question off the page once its answer was accepted (the window removes it too, without an event). */
export function answered(id: number): void {
  sshLink.questions = sshLink.questions.filter((q) => q.id !== id)
}
