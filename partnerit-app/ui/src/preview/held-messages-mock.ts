// PREVIEW-ONLY: the person's messages to agents that were not sent because of a possible secret (../held-messages.ts), in the
// approval panel (panel=approvals) or told of by a notification.
//   heldmsg=one          the message of the Claude Code tab (tab=2) held a piece of an .rdp file with one possible password; the terminal
//                        shows what the CLI said about it
//   heldmsg=several      three possible secrets in one message; summary: two, and the entry that sums up 12 more
//   heldmsg=two          two such messages of that agent
//   heldmsg=notab        the conversation has no tab
//   heldmsgerr=not_recorded|not_found  every answer fails with that code
//   heldmsgdo=allow      Approve is pressed
//   heldmsggoes=replaced|ended  the event `preview-message-goes` puts a newer one in the place of this one, or ends it
//   incevidence=gone     its original lines are not held any more
//   incprompt=1          with view=incidents: an incident of a blocked message, and one whose value was then sent with consent
import type { Incident, SecretQuestion } from '../api'
import { workspace } from '../workspace'
import { emit } from './emit'
import * as F from './fixtures'

const CONVERSATION = 'conv-demo-0001'
const until = async (fn: () => unknown) => {
  for (let i = 0; i < 100 && !fn(); i++) await new Promise((r) => setTimeout(r, 50))
}

const RDP = ['full address:s:win01.example.test', 'username:s:demo-admin', 'password:s:', 'enablerdsaadauth:i:1']
const ENV = ['DB_HOST=db01.example.test', 'DB_PASSWORD=', 'API_TOKEN=', 'DEBUG=false']
/** The lines of a message, the one with the value at its end, and what was found. The values are visibly made up. */
const FOUND: Record<string, { lines: string[]; at: number; rule: string; type: string; value: string; first: number }> = {
  'inc-demo-0030': { lines: RDP, at: 2, rule: 'text.secret.config.password', type: 'password', value: 'made-up-password', first: 3 },
  'inc-demo-0031': { lines: ENV, at: 1, rule: 'text.secret.config.password', type: 'password', value: 'made-up-value', first: 1 },
  'inc-demo-0032': { lines: ENV, at: 2, rule: 'text.secret.config.named-value', type: 'token', value: 'made-up-token-for-the-preview', first: 1 },
}
const ago = (ms: number) => new Date(Date.now() - ms).toISOString()

function incidentOf(id: string): Incident {
  const { lines, at, rule, type, first } = FOUND[id]
  const marker = `[REDACTED:${type}:1]`
  const start = lines.slice(0, at + 1).join('\n').length
  return {
    ...F.incidents[1], id, rule, secret_type: type, marker, occurrences: 1, detected_at: ago(20_000), route: 'user_prompt',
    who: { user: F.ACCOUNT, conversation: CONVERSATION }, where: { system: null, host: null, session: null }, subject: undefined, agent_tool: undefined, cli: 'claude',
    location: { origin: { kind: 'hook', event: 'UserPromptSubmit', cli: 'claude' }, field: 'prompt', line: at + first, offset: null },
    reached: { model: 'no', host: 'no', disk: 'unknown' }, state: { state: 'open' },
    excerpt: { text: lines.map((l, i) => (i === at ? l + marker : l)).join('\n'), marker: { start, end: start + marker.length }, first_line: first, cut_start: false, cut_end: false },
  }
}

export function heldMessagesPreview(q: URLSearchParams) {
  const kind = q.get('heldmsg')
  const secret = (id: string) => ({ incident_id: id, rule: FOUND[id].rule, secret_type: FOUND[id].type })
  const question = (id: number, secrets: SecretQuestion['secrets'], conversation = CONVERSATION): SecretQuestion => ({ id, conversation, cli: 'claude', asked_at: ago(20_000 - id * 1000), secrets })
  let questions: SecretQuestion[] = []
  if (kind === 'one') questions = [question(1, [secret('inc-demo-0030')])]
  if (kind === 'several') questions = [question(1, Object.keys(FOUND).map(secret))]
  if (kind === 'summary') questions = [question(1, [secret('inc-demo-0031'), secret('inc-demo-0032'), { incident_id: 'inc-demo-0033', rule: 'text.secret.config.password', secret_type: 'password', more_secrets: 12 }])]
  if (kind === 'two') questions = [question(1, [secret('inc-demo-0031')]), question(2, [secret('inc-demo-0030')])]
  if (kind === 'notab') questions = [question(1, [secret('inc-demo-0030')], 'conv-demo-0077')]
  const incidents: Incident[] = kind ? Object.keys(FOUND).map(incidentOf) : []
  if (q.get('incprompt') === '1') incidents.push(incidentOf('inc-demo-0030'), { ...incidentOf('inc-demo-0032'), reached: { model: 'yes', host: 'no', disk: 'unknown' }, sent_with_consent: { by: F.ACCOUNT, at: ago(5_000) } })
  const changed = () => void emit('secret-prompts', { questions })
  window.addEventListener('preview-message-goes', () => {
    questions = q.get('heldmsggoes') === 'replaced' ? [question(9, [secret('inc-demo-0032')])] : []
    changed()
  })
  return {
    incidents,
    values: Object.fromEntries(Object.entries(FOUND).map(([id, f]) => [id, f.value])) as Record<string, string>,
    handle(cmd: string, args: Record<string, unknown>): { value: unknown } | undefined {
      if (cmd === 'secret_prompts_pending') return { value: { questions } }
      if (cmd !== 'secret_prompt_answer') return
      const err = q.get('heldmsgerr')
      if (err) throw { code: `prompt_${err}`, data: null }
      if (!questions.some((x) => x.id === args.id)) throw { code: 'prompt_not_found', data: null }
      questions = questions.filter((x) => x.id !== args.id)
      setTimeout(changed, 50)
      return { value: null }
    },
    /** What the CLI shows after such a message. */
    async scenario(): Promise<void> {
      if (!kind || kind === 'notab') return
      const tabOf = () => workspace.tabs.find((t) => t.session.id === 'term-agent-1')
      await until(tabOf)
      await new Promise((r) => setTimeout(r, 200))
      tabOf()?.session.term.write(['\x1b[2J\x1b[H\x1b[1mClaude Code\x1b[0m  ~/projects/demo-site', '', '> What does this file do?', '  full address:s:win01.example.test ...', '', '\x1b[33mUserPromptSubmit operation blocked by hook\x1b[0m', '', '> '].join('\r\n'))
      if (q.get('heldmsgdo') !== 'allow') return
      for (let i = 0; i < 12 && document.querySelector('[data-testid=hold-message]') && !document.querySelector('[data-testid=approvals-problem]'); i++) {
        await until(() => document.querySelector('[data-testid=hold-message-approve]:not([aria-disabled=true])'))
        document.querySelector<HTMLElement>('[data-testid=hold-message-approve]')?.click()
        await new Promise((r) => setTimeout(r, 200))
      }
    },
  }
}
