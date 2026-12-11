// Unit checks of the interface-language rules that need no server or database: parsing of Accept-Language and the
// precedence of the stored choice, the cookie and the header. Run by tests/e2e.sh (and alone) as
// `npx tsx tests/locale-unit.ts`; prints one PASS/FAIL line per assertion and exits 1 when any failed.
import { isLanguageChoice, localeFromAcceptLanguage as parse, pickLocale } from '../shared/utils/locale'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const header = (value: string | undefined, expected: 'pl' | 'en') => check(parse(value) === expected, `Accept-Language ${JSON.stringify(value)} gives ${expected}`, parse(value))

header('pl-PL,pl;q=0.9,en;q=0.8', 'pl')
header('en-US,pl;q=0.9', 'en')
header('en;q=0.5,pl;q=0.9', 'pl')
header(undefined, 'en')
header('', 'en')
header('PL', 'pl')
header('pl', 'pl')
header('pl_PL', 'pl')
header('de,pl;q=0.5', 'en')
header('*', 'en')
header('*,pl;q=0.5', 'en')
header('pl;q=0,en', 'en')
header('en;q=0.8,pl;q=0.8', 'en')
header('pl;q=0.8,en;q=0.8', 'pl')
header('pl;q=banana,en', 'en')
header(';;;,,,\u0000garbage', 'en')
header('plx', 'en')
check(parse('x'.repeat(5000) + ',pl') === 'en', 'an Accept-Language header longer than 1000 characters is cut off before parsing')

const h = 'pl-PL,en;q=0.5'
check(pickLocale({ signedIn: true, stored: 'en', header: h }) === 'en', 'a stored choice "en" overrides a Polish header')
check(pickLocale({ signedIn: true, stored: 'pl', header: 'en-US' }) === 'pl', 'a stored choice "pl" overrides an English header')
check(pickLocale({ signedIn: true, stored: 'en', cookie: 'pl', header: h }) === 'en', 'the stored choice beats a disagreeing cookie')
check(pickLocale({ signedIn: true, stored: 'auto', header: h }) === 'pl', '"auto" falls back to the header')
check(pickLocale({ signedIn: true, stored: 'auto', cookie: 'en', header: h }) === 'pl', '"auto" of a signed-in user ignores an older cookie')
check(pickLocale({ signedIn: true, stored: null, header: 'en' }) === 'en', 'a signed-in user without a stored choice follows the header')
check(pickLocale({ signedIn: false, cookie: 'en', header: h }) === 'en', 'without a session the cookie of an earlier choice is used (sign-in page)')
check(pickLocale({ signedIn: false, cookie: 'xx', header: h }) === 'pl', 'an invalid cookie is ignored')
check(pickLocale({ signedIn: false, header: undefined }) === 'en', 'no session, no cookie, no header gives English')
check(pickLocale({ signedIn: false, stored: 'pl', header: 'en' }) === 'en', 'a stored choice is not used without a session')

check(['pl', 'en', 'auto'].every(isLanguageChoice) && !['fr', '', null, 1].some(isLanguageChoice), 'only "pl", "en" and "auto" are language choices')

process.exit(fails ? 1 : 0)
