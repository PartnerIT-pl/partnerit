#!/usr/bin/env bash
# Type-checks the test core and the headless test driver (job-7ed6). The narrow checks of a work package build neither,
# so a change of a shared type broke partnerit-core/src/test_driver.rs and tests/driver unnoticed until the combined run.
# Run it after changing a type that more than one crate uses (the services, the tools, the audit record, the link).
#
# Usage: partnerit-app/scripts/check-test-programs.sh    (from anywhere; takes the heavy-build lock itself)
set -euo pipefail

app="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
limited="$app/../scripts/run-limited.sh"
cd "$app"
# One after the other, not in one cargo call: a joint call would unify the features of both and could hide a missing one.
"$limited" --heavy -- cargo check -p partnerit-test-driver
"$limited" --heavy -- cargo check -p partnerit-core --features test-driver
echo "check-test-programs: ok"
