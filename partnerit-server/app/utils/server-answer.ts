// The server's own short message for a request it did not accept, in the visitor's language. The administration API
// (createError in server/api/admin) and the manager API (ParamError in server/lib/manager/params.ts, `{v, error,
// message}`) answer in English and give no code finer than `invalid_request`, so the known messages are matched here by
// their wording; a message that matches nothing is shown as the server wrote it, marked as English. Keep the patterns in
// step with those handlers: a changed wording on the server falls back to the English text, it does not break a page.

export interface ServerAnswer {
  /** Catalogue key and its parameters; null when the message is shown as it is. */
  key: string | null
  params: Record<string, string>
  /** The server's message, for the fallback. */
  text: string
}

type Rule = [RegExp, string, readonly string[]]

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

/**
 * What the page shows of the server's message; null when there is nothing worth showing (no message, or the placeholder
 * "Server Error" that Nitro writes in place of a message it hides, for example a refusal of the authentication library).
 */
export function serverAnswer(message: string | null | undefined): ServerAnswer | null {
  const text = (message ?? '').trim()
  if (!text || text === 'Server Error') return null
  for (const [pattern, key, names] of RULES) {
    const found = pattern.exec(text)
    if (found) return { key, params: Object.fromEntries(names.map((name, index) => [name, found[index + 1] ?? ''])), text }
  }
  return { key: null, params: {}, text }
}
