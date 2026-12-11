// The server's own short message for a request it did not accept, in the visitor's language. The administration API
// and the manager API answer `{v, error, message, param?, details?}` (server/lib/manager/refusal.ts): `error` is a code
// the catalogue has a sentence for, `param` names the parameter at fault and `details` carry the numbers and the list
// the sentence needs. An answer without a known code (a code the page has no text for, or an older server that gave
// only `invalid_request`) is matched by the wording of its English message; one that matches nothing is shown as the
// server wrote it, marked as English. A changed wording on the server therefore falls back to the English text, it does
// not break a page.

/** The refusal as the page keeps it: the fields of the server's answer. */
export interface ServerRefusal {
  code: string
  message: string
  param?: string
  details?: Record<string, string | number>
}

export interface ServerAnswer {
  /** Catalogue key and its parameters; null when the message is shown as it is. */
  key: string | null
  params: Record<string, string>
  /** The server's message, for the fallback. */
  text: string
}

type Rule = [RegExp, string, readonly string[]]

/** Code of the server's answer, then the catalogue key; `params` of the sentence are read from `param` and `details` (see `fromCode`). */
const CODES: Readonly<Record<string, string>> = {
  cannot_ban_self: 'answer.cannotBanSelf',
  cannot_delete_self: 'answer.cannotDeleteSelf',
  cannot_drop_own_admin: 'answer.cannotDropOwnAdmin',
  invalid_email: 'answer.invalidEmail',
  invalid_roles: 'answer.invalidRoles',
  email_taken: 'answer.emailTaken',
  unknown_parameter: 'answer.unknownParameter',
  given_once: 'answer.givenOnce',
  not_text: 'answer.notText',
  too_long: 'answer.tooLong',
  invalid_choice: 'answer.oneOf',
  invalid_date: 'answer.date',
  out_of_range: 'answer.integerRange',
  not_whole_number: 'answer.wholeNumber',
  not_flag: 'answer.onOff',
  from_after_to: 'answer.fromAfterTo',
}

const RULES: readonly Rule[] = [
  // ---- administration ----
  [/^an administrator cannot ban themselves$/, 'answer.cannotBanSelf', []],
  [/^an administrator cannot delete themselves$/, 'answer.cannotDeleteSelf', []],
  [/^an administrator cannot remove their own admin role$/, 'answer.cannotDropOwnAdmin', []],
  [/^invalid email$/, 'answer.invalidEmail', []],
  [/^invalid roles$/, 'answer.invalidRoles', []],
  // ---- parameters of a list (manager API) and numbers of a setting ----
  [/^unknown parameter "(.*)"$/, 'answer.unknownParameter', ['name']],
  [/^(\w+) must be given once$/, 'answer.givenOnce', ['name']],
  [/^(\w+) must be a string$/, 'answer.notText', ['name']],
  [/^(\w+) is at most (\d+) characters$/, 'answer.tooLong', ['name', 'max']],
  [/^(\w+) must be one of: (.*)$/, 'answer.oneOf', ['name', 'values']],
  [/^(\w+) must be an ISO 8601 date or date-time$/, 'answer.date', ['name']],
  [/^(\w+) must be an integer from (-?\d+) to (-?\d+)$/, 'answer.integerRange', ['name', 'min', 'max']],
  [/^(\w+) must be a whole number$/, 'answer.wholeNumber', ['name']],
  [/^(\w+) must be 1 or 0$/, 'answer.onOff', ['name']],
  [/^from is after to$/, 'answer.fromAfterTo', []],
]

/** The sentence of a code, when the catalogue has one; `serverAnswer` checks that the answer carried what it names. */
function fromCode(refusal: ServerRefusal): ServerAnswer | null {
  const key = CODES[refusal.code]
  if (!key) return null
  const params: Record<string, string> = {}
  if (refusal.param !== undefined) params.name = refusal.param
  for (const [name, value] of Object.entries(refusal.details ?? {})) params[name] = String(value)
  return { key, params, text: refusal.message }
}

/** The names a catalogue sentence takes, by key (the placeholders of the English text), so that `fromCode` can tell a complete answer. */
const NEEDS: Readonly<Record<string, readonly string[]>> = {
  'answer.unknownParameter': ['name'],
  'answer.givenOnce': ['name'],
  'answer.notText': ['name'],
  'answer.tooLong': ['name', 'max'],
  'answer.oneOf': ['name', 'values'],
  'answer.date': ['name'],
  'answer.integerRange': ['name', 'min', 'max'],
  'answer.wholeNumber': ['name'],
  'answer.onOff': ['name'],
}

/**
 * What the page shows of the server's answer: a refusal with its code, or just the message (a string). Null when there is
 * nothing worth showing (no message, or the placeholder "Server Error" that Nitro writes in place of a message it hides).
 */
export function serverAnswer(input: ServerRefusal | string | null | undefined): ServerAnswer | null {
  const refusal = typeof input === 'object' && input !== null ? input : null
  const text = ((refusal ? refusal.message : input) ?? '').toString().trim()
  if (refusal) {
    const coded = fromCode(refusal)
    if (coded && (NEEDS[coded.key!] ?? []).every((name) => name in coded.params)) return { ...coded, text: text || coded.text }
  }
  if (!text || text === 'Server Error') return null
  for (const [pattern, key, names] of RULES) {
    const found = pattern.exec(text)
    if (found) return { key, params: Object.fromEntries(names.map((name, index) => [name, found[index + 1] ?? ''])), text }
  }
  return { key: null, params: {}, text }
}

/** The refusal in the data of a failed `$fetch` (`error.data`), or an empty one when it has no message; the text is cut short. */
export function refusalOfError(error: unknown): ServerRefusal | null {
  const data = (error as { data?: { error?: unknown; message?: unknown; param?: unknown; details?: unknown } } | null)?.data
  if (typeof data?.message !== 'string') return null
  const details = data.details && typeof data.details === 'object' ? Object.fromEntries(Object.entries(data.details as Record<string, unknown>).filter((e): e is [string, string | number] => typeof e[1] === 'string' || typeof e[1] === 'number')) : undefined
  return {
    code: typeof data.error === 'string' ? data.error : '',
    message: data.message.slice(0, 200),
    ...(typeof data.param === 'string' ? { param: data.param.slice(0, 40) } : {}),
    ...(details ? { details } : {}),
  }
}
