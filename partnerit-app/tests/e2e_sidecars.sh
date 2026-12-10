#!/usr/bin/env bash
# Shared by the end-to-end scripts that run the bundled bd. Sourced, not run.
# A fresh checkout or worktree has no sidecars/bin (it is gitignored); without bd the cases fail late with "the host
# does not offer bd". e2e_require_bd stops at once and names the missing file and the command that provides it.
# Usage: source "$APP/tests/e2e_sidecars.sh"; e2e_require_bd   (APP is partnerit-app/)
e2e_require_bd() {
  local triple bd
  triple="$(rustc -vV | sed -n 's/^host: //p')"
  bd="$APP/sidecars/bin/$triple/bd"
  if [ ! -x "$bd" ]; then
    echo "FAIL: missing partnerit-app/sidecars/bin/$triple/bd (the bundled bd): run partnerit-app/sidecars/fetch.sh"
    exit 1
  fi
}
