#!/usr/bin/env bash
# A "browser" of the window self-test that does nothing (the application's PARTNERIT_SELFTEST_BROWSER, test builds only): it
# receives the authorization URL and leaves it unanswered, so the window stays in "waiting for the browser" until the user
# cancels or the login's time limit runs out (cases login-cancel and login-timeout).
exit 0
