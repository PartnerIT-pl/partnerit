#!/usr/bin/env bash
# The scripted "browser" of the window self-test (the application's PARTNERIT_SELFTEST_BROWSER, test builds only): receives the
# authorization URL as its one argument and plays the user with the fake test account, over HTTP, with password and TOTP
# (tests/auth/helper.mjs `browser`). Its output goes to a log in the test's work directory; the test judges the result
# by what the window shows.
set -u
: "${PARTNERIT_E2E_HELPER:?}" "${E2E_WORK:?}" "${PARTNERIT_SELFTEST_EMAIL:?}"
exec node "$PARTNERIT_E2E_HELPER" browser "$1" "$PARTNERIT_SELFTEST_EMAIL" >>"$E2E_WORK/browser-out.log" 2>&1
