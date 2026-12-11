#!/usr/bin/env bash
# Fails when the release dependency graph of a package contains the headless test driver or turns on the
# `test-driver` feature of any library (the switch that lets test code keep launch directories and, later, script
# answers). Release graph = normal dependencies for every target platform; dev-dependencies are not part of a release.
#
# It also fails when the window crate has its own `dev-no-login` or `ui-selftest` feature enabled, and when the
# test-only parts of the login (the scripted browser opener and the file token store of the window self-test, in
# src-tauri/src/selftest_login.rs) can be reached without the `ui-selftest` feature: the module must be declared and
# referenced only behind `#[cfg(feature = "ui-selftest")]`. The same holds for the test-only direct tool call of the
# window self-test (src-tauri/src/selftest_tools.rs, which needs `partnerit-mcp/test-driver`). With PARTNERIT_CHECK_BINARY=build (a
# default-feature debug build is made) or PARTNERIT_CHECK_BINARY=<path of a built executable>, the executable is also searched
# for text that only those modules contain (the command names and environment variables of the test-only parts).
#
# Usage: scripts/check-release-has-no-test-driver.sh [package]   (default: partnerit-app, the window crate)
# Exit codes: 0 clean, 1 the driver, a test feature or a test-only part is in the build, 2 cargo tree failed.
set -u
pkg="${1:-partnerit-app}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tree="$(cd "$here" && cargo tree -p "$pkg" -e normal,features --target all --prefix none 2>&1)" || {
  echo "FAIL: cargo tree for $pkg failed:" >&2
  printf '%s\n' "$tree" | tail -5 >&2
  exit 2
}
bad=0
if printf '%s\n' "$tree" | grep -q '^partnerit-test-driver '; then
  echo "FAIL: the release graph of $pkg contains the partnerit-test-driver crate"
  bad=1
fi
features="$(printf '%s\n' "$tree" | grep -E 'feature "test-driver"' | sort -u)"
if [ -n "$features" ]; then
  echo "FAIL: the release graph of $pkg turns on the test-driver feature:"
  printf '  %s\n' "$features"
  bad=1
fi
# The window crate's own test features (`dev-no-login` bypasses the login, `ui-selftest` runs the scripted check) must
# be off in a default-feature build. Its own features show up only in the inverted tree.
own="$(cd "$here" && cargo tree -p "$pkg" -e features --target all --prefix none -i "$pkg" 2>&1)" || {
  echo "FAIL: cargo tree -i for $pkg failed:" >&2
  printf '%s\n' "$own" | tail -5 >&2
  exit 2
}
enabled="$(printf '%s\n' "$own" | grep -E "^$pkg feature \"(dev-no-login|ui-selftest)\"" | sort -u)"
if [ -n "$enabled" ]; then
  echo "FAIL: a default-feature build of $pkg has a test feature enabled:"
  printf '  %s\n' "$enabled"
  bad=1
fi
# The test-only login parts of the window crate. Every line outside the module that names it must follow a
# `cfg(feature = "ui-selftest")` line closely (the module declaration, the one function that builds the replacements,
# the self-test commands).
if [ "$pkg" = partnerit-app ]; then
  src="$here/src-tauri/src"
  for module in selftest_login selftest_tools; do
    if [ ! -f "$src/$module.rs" ]; then
      echo "FAIL: $src/$module.rs does not exist; this check no longer guards a test-only part"
      bad=1
    fi
    for file in "$src"/*.rs; do
      [ "$(basename "$file")" = "$module.rs" ] && continue
      while IFS=: read -r number text; do
        case "$(printf '%s' "$text" | sed 's/^[[:space:]]*//')" in //*) continue ;; esac
        from=$((number > 6 ? number - 6 : 1))
        if ! sed -n "${from},$((number - 1))p" "$file" | grep -q 'cfg(feature = "ui-selftest")'; then
          echo "FAIL: $(basename "$file"):$number refers to $module without a cfg(feature = \"ui-selftest\") just before it:"
          printf '  %s\n' "$text"
          bad=1
        fi
      done < <(grep -n "$module" "$file")
    done
  done
  if [ -n "${PARTNERIT_CHECK_BINARY:-}" ]; then
    binary="$PARTNERIT_CHECK_BINARY"
    if [ "$binary" = build ]; then
      (cd "$here" && cargo build -q -p "$pkg" --message-format=json >"${TMPDIR:-/tmp}/partnerit-check-build.$$" 2>/dev/null) || {
        echo "FAIL: the default-feature build of $pkg failed" >&2
        rm -f "${TMPDIR:-/tmp}/partnerit-check-build.$$"
        exit 2
      }
      binary="$(grep -o '"executable":"[^"]*partnerit-app"' "${TMPDIR:-/tmp}/partnerit-check-build.$$" | tail -1 | cut -d'"' -f4)"
      rm -f "${TMPDIR:-/tmp}/partnerit-check-build.$$"
    fi
    if [ ! -f "$binary" ]; then
      echo "FAIL: no executable to search: $binary" >&2
      exit 2
    fi
    if grep -a -q -e 'PARTNERIT_SELFTEST_BROWSER' -e 'the test token file' "$binary"; then
      echo "FAIL: the executable $binary contains the test-only browser opener or token store"
      bad=1
    fi
    if grep -a -q -e 'selftest_tool_call' -e 'PARTNERIT_SELFTEST_SSH_PASSWORD' -e 'conv-window-selftest' "$binary"; then
      echo "FAIL: the executable $binary contains the test-only direct tool call of the self-test"
      bad=1
    fi
    # The test targets of the self-test's SSH, RDP and web cases (job-dx5): the commands that hand the page a test
    # container's address and its visibly fake password, and their environment variables. The RDP, VNC and web crates
    # themselves have no test-only code (no `test-driver` feature, no PARTNERIT_SELFTEST_ variables).
    if grep -a -q -e 'selftest_ssh_target' -e 'selftest_ssh_state' -e 'PARTNERIT_SELFTEST_SSH_TARGET' \
      -e 'selftest_rdp_target' -e 'PARTNERIT_SELFTEST_RDP_TARGET' -e 'PARTNERIT_SELFTEST_RDP_PORT' -e 'PARTNERIT_SELFTEST_RDP_PASSWORD' \
      -e 'selftest_web_target' -e 'PARTNERIT_SELFTEST_WEB_URL' "$binary"; then
      echo "FAIL: the executable $binary contains a test-only target of the self-test (SSH, RDP or web)"
      bad=1
    fi
    # The restart test of the work mode (tests/e2e-mode.sh): the switch and its files.
    if grep -a -q -e 'PARTNERIT_SELFTEST_MODE_RESTART' -e 'PARTNERIT_SELFTEST_REPLACED_PID' -e 'mode-first.json' "$binary"; then
      echo "FAIL: the executable $binary contains the test-only restart test of the work mode"
      bad=1
    fi
    # The test-only agent start with a first prompt and a model, and the agent state of the self-test (work package 1.3b).
    if grep -a -q -e 'selftest_agent_start' -e 'selftest_agent_state' -e 'PARTNERIT_SELFTEST_GUARD_S' -e 'PARTNERIT_SELFTEST_AGENT_WORKDIR' "$binary"; then
      echo "FAIL: the executable $binary contains the test-only agent start or agent state of the self-test"
      bad=1
    fi
  fi
fi
[ "$bad" = 0 ] && echo "PASS: the release graph of $pkg has no test driver, no test-driver feature, no dev-no-login and no ui-selftest, and the test-only login parts, the test-only direct tool call, the test targets of the SSH, RDP and web cases and the test-only agent start are behind ui-selftest"
exit "$bad"
