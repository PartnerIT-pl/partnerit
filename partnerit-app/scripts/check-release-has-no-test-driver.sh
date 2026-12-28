#!/usr/bin/env bash
# Fails when the release dependency graph of a released program contains a test program (the headless test driver
# `partnerit-test-driver`, the headless window client `partnerit-test-window`) or turns on the `test-driver` feature of
# any library (the switch that lets test code keep launch directories, script answers and call tools directly). Release
# graph = normal dependencies for every target platform; dev-dependencies are not part of a release.
#
# The released programs are the window (`partnerit-app`) and the core (`partnerit-core`); without an argument both are
# checked.
#
# Window: it also fails when the window crate has its own `dev-no-login` or `ui-selftest` feature enabled, and when the
# test-only commands of the window self-test (src-tauri/src/selftest_tools.rs: the direct tool call and the agent start and
# state through the core's test driver, the hold of the login redirect, the test targets of the SSH, RDP and web cases) can be reached without the `ui-selftest` feature: the
# module must be declared and referenced only behind `#[cfg(feature = "ui-selftest")]`.
# Core: it also fails when the core's own `test-driver` feature is enabled in a default-feature build, and when its
# test-only commands and options (partnerit-core/src/test_driver.rs: `test_tool_call`, `test_agent_start`, `--test-home`) can be reached without that feature: the
# module must be declared and referenced only behind `#[cfg(feature = "test-driver")]`.
#
# Both: the headless window client with its scripted answers (tests/window-client) stays a test program of its own crate:
# its binary is built only with its `test-driver` feature, no file that builds or packages a release names it or the
# stand-in agent of the jumphost tests, and no executable of a released program contains its text.
#
# With PARTNERIT_CHECK_BINARY=build (a default-feature debug build of each checked program is made) or
# PARTNERIT_CHECK_BINARY=<path of a built executable> (only when one package is named), the executable is also searched
# for text that only the test-only parts contain (their command names and environment variables).
#
# Usage: scripts/check-release-has-no-test-driver.sh [package]   (partnerit-app or partnerit-core; default: both)
# Exit codes: 0 clean, 1 a test program, a test feature or a test-only part is in the build, 2 cargo tree or the build
# failed.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$here/.." && pwd)"

# fail_unless_behind_cfg <source dir> <module> <feature>: every line outside the module's file that names the module
# must follow a `cfg(feature = "<feature>")` line closely (the module declaration, a command list).
fail_unless_behind_cfg() {
  local src=$1 module=$2 feature=$3 file number text from
  if [ ! -f "$src/$module.rs" ]; then
    echo "FAIL: $src/$module.rs does not exist; this check no longer guards a test-only part"
    bad=1
  fi
  for file in "$src"/*.rs; do
    [ "$(basename "$file")" = "$module.rs" ] && continue
    while IFS=: read -r number text; do
      case "$(printf '%s' "$text" | sed 's/^[[:space:]]*//')" in //*) continue ;; esac
      from=$((number > 6 ? number - 6 : 1))
      if ! sed -n "${from},$((number - 1))p" "$file" | grep -q "cfg(feature = \"$feature\")"; then
        echo "FAIL: $(basename "$file"):$number refers to $module without a cfg(feature = \"$feature\") just before it:"
        printf '  %s\n' "$text"
        bad=1
      fi
    done < <(grep -n "$module" "$file")
  done
}

# test_programs_stay_out: the window client's binary needs its feature, and no file that builds or packages a release
# names it or the stand-in agent.
test_programs_stay_out() {
  local manifest="$here/tests/window-client/Cargo.toml" file
  if ! sed -n '/^\[\[bin\]\]/,/^\[/p' "$manifest" | grep -q 'required-features = \["test-driver"\]'; then
    echo "FAIL: the binary of the headless window client no longer needs its test-driver feature ($manifest)"
    bad=1
  fi
  for file in "$root/scripts/release.sh" "$root/scripts/aur.sh" "$root/scripts/repos.sh" "$here/src-tauri/tauri.conf.json" \
    "$here/src-tauri/Cargo.toml" "$root/partnerit-core/Cargo.toml"; do
    [ -f "$file" ] || continue
    if grep -q -e 'partnerit-test-window' -e 'stand-in-claude' "$file"; then
      echo "FAIL: $file names a test program (partnerit-test-window, stand-in-claude)"
      bad=1
    fi
  done
  if grep -rq -e 'partnerit-test-window' -e 'stand-in-claude' "$root/packaging" "$root/partnerit-core/packaging" 2>/dev/null; then
    echo "FAIL: a package file names a test program (partnerit-test-window, stand-in-claude)"
    bad=1
  fi
}

# built_binary <package> <binary name>: a default-feature debug build of the package; prints the executable's path.
built_binary() {
  local log="${TMPDIR:-/tmp}/partnerit-check-build.$$"
  (cd "$here" && cargo build -q -p "$1" --bin "$2" --message-format=json >"$log" 2>/dev/null) || {
    rm -f "$log"
    return 1
  }
  grep -o "\"executable\":\"[^\"]*/$2\"" "$log" | tail -1 | cut -d'"' -f4
  rm -f "$log"
}

check_package() {
  local pkg=$1 binary=${2:-} tree features rdp own enabled
  tree="$(cd "$here" && cargo tree -p "$pkg" -e normal,features --target all --prefix none 2>&1)" || {
    echo "FAIL: cargo tree for $pkg failed:" >&2
    printf '%s\n' "$tree" | tail -5 >&2
    exit 2
  }
  for test_program in partnerit-test-driver partnerit-test-window; do
    if printf '%s\n' "$tree" | grep -q "^$test_program "; then
      echo "FAIL: the release graph of $pkg contains the $test_program crate"
      bad=1
    fi
  done
  features="$(printf '%s\n' "$tree" | grep -E 'feature "test-driver"' | sort -u)"
  if [ -n "$features" ]; then
    echo "FAIL: the release graph of $pkg turns on the test-driver feature:"
    printf '  %s\n' "$features"
    bad=1
  fi
  # The fence of the tests (partnerit-link's `test-fence`, crates/link/src/fence.rs, job-52v5) belongs to test builds.
  if printf '%s\n' "$tree" | grep -q 'feature "test-fence"'; then
    echo "FAIL: the release graph of $pkg turns on the test-fence feature of partnerit-link"
    bad=1
  fi
  # The points where the tests stop the audit log's writer (partnerit-audit's `test-sync`).
  if printf '%s\n' "$tree" | grep -q 'feature "test-sync"'; then
    echo "FAIL: the release graph of $pkg turns on the test-sync feature of partnerit-audit"
    bad=1
  fi
  # The fake Microsoft sign-in authority of the tests (partnerit-rdp's `test-authority`, crates/rdp/src/entra/authority.rs):
  # a release signs in at Microsoft only. The question is asked of the inverted tree: the package's own feature
  # (`ui-selftest`) can turn it on, and the plain tree does not show a feature turned on that way.
  rdp="$(cd "$here" && cargo tree -p "$pkg" -e normal,features --target all --prefix none -i partnerit-rdp 2>&1)" || {
    echo "FAIL: cargo tree -i partnerit-rdp for $pkg failed:" >&2
    printf '%s\n' "$rdp" | tail -5 >&2
    exit 2
  }
  if printf '%s\n' "$rdp" | grep -q 'feature "test-authority"'; then
    echo "FAIL: the release graph of $pkg turns on the test-authority feature of partnerit-rdp"
    bad=1
  fi
  # The package's own test features must be off in a default-feature build. Its own features show up only in the
  # inverted tree.
  own="$(cd "$here" && cargo tree -p "$pkg" -e features --target all --prefix none -i "$pkg" 2>&1)" || {
    echo "FAIL: cargo tree -i for $pkg failed:" >&2
    printf '%s\n' "$own" | tail -5 >&2
    exit 2
  }
  enabled="$(printf '%s\n' "$own" | grep -E "^$pkg feature \"(dev-no-login|ui-selftest|test-driver)\"" | sort -u)"
  if [ -n "$enabled" ]; then
    echo "FAIL: a default-feature build of $pkg has a test feature enabled:"
    printf '  %s\n' "$enabled"
    bad=1
  fi
  case "$pkg" in
    partnerit-app) fail_unless_behind_cfg "$here/src-tauri/src" selftest_tools ui-selftest ;;
    partnerit-core) fail_unless_behind_cfg "$root/partnerit-core/src" test_driver test-driver ;;
  esac
  [ -n "$binary" ] || return 0
  if [ "$binary" = build ]; then
    binary="$(built_binary "$pkg" "$pkg")" || {
      echo "FAIL: the default-feature build of $pkg failed" >&2
      exit 2
    }
  fi
  if [ ! -f "$binary" ]; then
    echo "FAIL: no executable to search: $binary" >&2
    exit 2
  fi
  if grep -a -q -e 'PARTNERIT_TEST_ROOT' "$binary"; then
    echo "FAIL: the executable $binary contains the fence of the tests (PARTNERIT_TEST_ROOT)"
    bad=1
  fi
  if grep -a -q -e 'FAKE-ENTRA-' "$binary"; then
    echo "FAIL: the executable $binary contains the fake Microsoft sign-in authority of the tests"
    bad=1
  fi
  # The window client and its scripted answers: its program name, its askpass-answer option and the variables its tests use.
  if grep -a -q -e 'partnerit-test-window' -e 'askpass-answer' -e 'PARTNERIT_TEST_SSH_PASSWORD' -e 'PARTNERIT_TEST_TARGET_PASSWORD' "$binary"; then
    echo "FAIL: the executable $binary contains text of the headless window client (partnerit-test-window)"
    bad=1
  fi
  case "$pkg" in
    partnerit-app)
      if grep -a -q -e 'selftest_tool_call' -e 'selftest_ssh_state' -e 'PARTNERIT_SELFTEST_SSH_PASSWORD' \
        -e 'selftest_agent_start' -e 'selftest_agent_state' -e 'selftest_observe_host' -e 'selftest_link_gap' \
        -e 'selftest_entra_ask' -e 'selftest_entra_seen' -e 'selftest_display_windows' -e 'selftest_display_window_close' "$binary"; then
        echo "FAIL: the executable $binary contains the test-only direct tool call of the self-test"
        bad=1
      fi
      # The self-test's login and its core (selftest_tools.rs): the test account typed into the login view and its TOTP
      # code written into the view, the reads of the core's refresh token and child processes, the test core's options
      # (login timers, guard wait, search path, HOME: PARTNERIT_SELFTEST_TUNING, _GUARD_S, _CORE_PATH, _CORE_HOME) and the
      # hold of the login redirect (PARTNERIT_SELFTEST_LOGIN_HOLD).
      if grep -a -q -e 'PARTNERIT_SELFTEST_PASSWORD' -e 'PARTNERIT_SELFTEST_TOTP_FILE' -e '__partneritTotp' \
        -e 'selftest_core_token' -e 'selftest_core_children' -e 'PARTNERIT_SELFTEST_TUNING' -e 'PARTNERIT_SELFTEST_GUARD_S' \
        -e 'PARTNERIT_SELFTEST_CORE_PATH' -e 'PARTNERIT_SELFTEST_CORE_HOME' -e 'PARTNERIT_SELFTEST_LOGIN_HOLD' "$binary"; then
        echo "FAIL: the executable $binary contains a test-only part of the self-test's login or of its core"
        bad=1
      fi
      # The test targets of the self-test's SSH, RDP and web cases (job-dx5): the commands that hand the page a test
      # container's address and its visibly fake password, and their environment variables. The RDP, VNC and web crates
      # themselves have no test-only code (no `test-driver` feature, no PARTNERIT_SELFTEST_ variables).
      if grep -a -q -e 'selftest_ssh_target' -e 'PARTNERIT_SELFTEST_SSH_TARGET' \
        -e 'selftest_rdp_target' -e 'PARTNERIT_SELFTEST_RDP_TARGET' -e 'PARTNERIT_SELFTEST_RDP_PORT' -e 'PARTNERIT_SELFTEST_RDP_PASSWORD' \
        -e 'selftest_vnc_target' -e 'PARTNERIT_SELFTEST_VNC_TARGET' -e 'PARTNERIT_SELFTEST_VNC_PORT' -e 'PARTNERIT_SELFTEST_VNC_PASSWORD' \
        -e 'selftest_web_target' -e 'PARTNERIT_SELFTEST_WEB_URL' "$binary"; then
        echo "FAIL: the executable $binary contains a test-only target of the self-test (SSH, RDP, VNC or web)"
        bad=1
      fi
      # The restart test of the work mode (tests/e2e-mode.sh): the switch and its files.
      if grep -a -q -e 'PARTNERIT_SELFTEST_MODE_RESTART' -e 'PARTNERIT_SELFTEST_REPLACED_PID' -e 'mode-first.json' "$binary"; then
        echo "FAIL: the executable $binary contains the test-only restart test of the work mode"
        bad=1
      fi
      ;;
    partnerit-core)
      # The core's test-only parts (src/test_driver.rs): the direct tool call and its two fixed conversations, the SSH
      # state, the isolated ssh's home, the agent start and state, and the options of the login's timers, the guard's wait
      # and the core's HOME, and the web tools' `web_relay_asked` records (crates/web-tools/src/manager.rs).
      if grep -a -q -e 'test_tool_call' -e 'conv-core-test' -e 'second-core-test' -e 'test_ssh_state' -e 'test-ssh-home' \
        -e 'test-login-tuning' -e 'test_agent_start' -e 'test_agent_state' -e 'test_observe_host' -e 'test-guard-wait' -e 'test-home' -e 'web_relay_asked' "$binary"; then
        echo "FAIL: the executable $binary contains a test-only part of the core (test_driver.rs)"
        bad=1
      fi
      ;;
  esac
}

case "${1:-}" in
  "") packages=(partnerit-app partnerit-core) ;;
  partnerit-app | partnerit-core) packages=("$1") ;;
  *) echo "usage: $0 [partnerit-app|partnerit-core]" >&2; exit 2 ;;
esac
binary="${PARTNERIT_CHECK_BINARY:-}"
if [ -n "$binary" ] && [ "$binary" != build ] && [ ${#packages[@]} -gt 1 ]; then
  echo "FAIL: PARTNERIT_CHECK_BINARY=<path> needs the package named (partnerit-app or partnerit-core)" >&2
  exit 2
fi
bad=0
test_programs_stay_out
for pkg in "${packages[@]}"; do
  check_package "$pkg" "$binary"
done
[ "$bad" = 0 ] && echo "PASS: the release graphs of ${packages[*]} have no test program (partnerit-test-driver, partnerit-test-window), no test-driver feature, no dev-no-login and no ui-selftest; the window client stays behind its feature and out of the packaging; the self-test's test-only parts are behind ui-selftest and the core's test tool call behind test-driver"
exit "$bad"
