// Unit checks of the error codes of the manager and administration API (server/lib/manager/refusal.ts, params.ts) and
// of the page's map from a code to a catalogue key (app/utils/server-answer.ts); no server or database. Run by
// tests/e2e.sh as `npx tsx tests/refusal-unit.ts`; prints one PASS/FAIL line per assertion, exits 1 on a failure.
import { APIError } from 'better-auth/api'
import { createError } from 'h3'
import { NotFound } from '../server/lib/manager/common'
import { integer, known, oneOf, ParamError, text } from '../server/lib/manager/params'
import { Refusal, refusalOf } from '../server/lib/manager/refusal'
import { refusalOfError, serverAnswer } from '../app/utils/server-answer'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const thrown = (run: () => unknown): unknown => {
  try {
    run()
  } catch (error) {
    return error
  }
  return undefined
}
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

// ---- the server: errors to answers ----
const library = refusalOf(new APIError('BAD_REQUEST', { code: 'USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL', message: 'User already exists. Use another email.' }))
check(library?.status === 400 && library.body.error === 'email_taken' && library.body.v === 1 && library.body.message === 'User already exists. Use another email.', 'a better-auth refusal for an existing e-mail is 400 email_taken', JSON.stringify(library))
const unmapped = refusalOf(new APIError('FORBIDDEN', { code: 'YOU_ARE_NOT_ALLOWED_TO_LIST_USERS', message: 'You are not allowed to list users' }))
check(unmapped?.status === 403 && unmapped.body.error === 'you_are_not_allowed_to_list_users', 'a library code without a code of our own is passed on in lower case, with its status', JSON.stringify(unmapped))
const noCode = refusalOf(new APIError('BAD_REQUEST', { message: 'some internal text' }))
check(noCode?.body.error === 'invalid_request' && noCode.body.message === 'refused', 'a library refusal without a code gets the code of its status and none of its text', JSON.stringify(noCode))
check(refusalOf(new APIError('INTERNAL_SERVER_ERROR', { code: 'X', message: 'boom' })) === null, 'a 5xx of the library is left to Nitro (its text stays hidden)')
check(refusalOf(new Error('stack and secrets')) === null && refusalOf(undefined) === null, 'an ordinary error is not turned into an answer')
const plain = refusalOf(new APIError('BAD_REQUEST', { code: 'INVALID_EMAIL', message: 'Invalid email' }))
check(plain !== null && !JSON.stringify(plain).includes('stack') && Object.keys(plain.body).sort().join() === 'error,message,v', 'the answer carries only v, error and message (no stack, no extra field) when there is no parameter', JSON.stringify(plain))
const h3 = refusalOf(createError({ statusCode: 403, statusMessage: 'forbidden', message: 'this action needs a different role' }))
check(h3?.status === 403 && h3.body.error === 'forbidden' && h3.body.message === 'this action needs a different role', 'a createError of the role check keeps its status code and message')
check(refusalOf(createError({ statusCode: 409, data: { error: 'busy' } }))?.body.error === 'busy', 'a createError that names a code keeps it')
check(refusalOf(new NotFound('user not found'))?.body.error === 'not_found', 'a missing record is 404 not_found')
const selfBan = refusalOf(new Refusal(400, 'cannot_ban_self', 'an administrator cannot ban themselves'))
check(selfBan?.status === 400 && selfBan.body.error === 'cannot_ban_self', 'a Refusal carries its own code')

// ---- the server: codes of the parameters ----
const code = (run: () => unknown) => {
  const error = thrown(run)
  return error instanceof ParamError ? refusalOf(error)?.body : undefined
}
check(same(code(() => known({ stat: 'x' }, ['state'])), { v: 1, error: 'unknown_parameter', message: 'unknown parameter "stat"', param: 'stat' }), 'an unknown parameter: unknown_parameter with its name in `param`')
check(same(code(() => text({ q: ['a', 'b'] }, 'q')), { v: 1, error: 'given_once', message: 'q must be given once', param: 'q' }), 'a repeated parameter: given_once')
check(code(() => text({ q: 'x'.repeat(201) }, 'q'))?.error === 'too_long' && code(() => text({ q: 'x'.repeat(201) }, 'q'))?.details?.max === 200, 'a long value: too_long with the bound in `details`')
check(same(code(() => oneOf({ state: 'bogus' }, 'state', ['open', 'closed'] as const))?.details, { values: 'open, closed' }) && code(() => oneOf({ state: 'bogus' }, 'state', ['open'] as const))?.error === 'invalid_choice', 'a value outside a list: invalid_choice with the list')
check(code(() => integer({ limit: '0' }, 'limit', 1, 200))?.error === 'out_of_range' && same(code(() => integer({ limit: '0' }, 'limit', 1, 200))?.details, { min: 1, max: 200 }) && code(() => integer({ limit: 'x' }, 'limit', 1, 200))?.param === 'limit', 'a number out of range: out_of_range with min and max')

// ---- the page: code to catalogue key ----
const wire = (error: unknown) => refusalOfError({ data: error })
check(serverAnswer(wire({ v: 1, error: 'email_taken', message: 'User already exists. Use another email.' }))?.key === 'answer.emailTaken', 'the page maps email_taken to its sentence')
const range = serverAnswer(wire({ v: 1, error: 'out_of_range', message: 'whatever the server writes', param: 'seconds', details: { min: 60, max: 2592000 } }))
check(range?.key === 'answer.integerRange' && same(range.params, { name: 'seconds', min: '60', max: '2592000' }), 'out_of_range with a parameter and bounds fills the sentence (the wording is not read)', JSON.stringify(range))
check(serverAnswer(wire({ v: 1, error: 'out_of_range', message: 'limit must be an integer from 1 to 200' }))?.key === 'answer.integerRange', 'a code without its details falls back to the wording of the message')
check(serverAnswer(wire({ v: 1, error: 'cannot_delete_self', message: 'x' }))?.key === 'answer.cannotDeleteSelf' && serverAnswer(wire({ v: 1, error: 'from_after_to', message: 'x' }))?.key === 'answer.fromAfterTo', 'codes without parameters map to their sentences')
const unknownCode = serverAnswer(wire({ v: 1, error: 'user_not_found', message: 'User not found' }))
check(unknownCode?.key === null && unknownCode.text === 'User not found', "a code the page has no text for shows the server's message as English")
check(serverAnswer(wire({ v: 1, error: 'invalid_request', message: 'invalid roles' }))?.key === 'answer.invalidRoles', 'an older server (invalid_request, English wording) is still understood')
check(serverAnswer('an administrator cannot ban themselves')?.key === 'answer.cannotBanSelf' && serverAnswer('Server Error') === null && serverAnswer(null) === null, 'a bare message string still works; the placeholder "Server Error" shows nothing')
check(refusalOfError({ data: { statusMessage: 'x' } }) === null && refusalOfError(new Error('x')) === null, 'an answer without a message gives no refusal')

process.exit(fails ? 1 : 0)
