#!/usr/bin/env bash
# Shared by the end-to-end scripts that open the application's window (e2e-window.sh, e2e-mode.sh). Sourced, not run.
#
# PARTNERIT_E2E_NESTED=1 runs the windows on a private X display instead of the owner's desktop: no window appears,
# and the test does not take the keyboard focus (stray typing broke runs twice, job-8vg.49). Unset or any other value:
# nothing changes, the windows open on the current desktop as before.
#
# Usage in a script:
#   source "$APP/tests/e2e_nested.sh"
#   cleanup() { ...; e2e_nested_stop; }   # the script's EXIT trap calls it, so it also runs after a failure or interrupt
#   e2e_nested_start                      # once, after the trap is set and before the first window starts
#
# e2e_nested_start:
#   - starts Xvnc (the nested X server installed on the workstation; Xvfb when Xvnc is missing) on the first free
#     display from :100 up, 1280x800, depth 24, no TCP listening for X, VNC only on localhost without a password (the
#     test display carries nothing of value and nothing outside this machine can reach it);
#   - waits until the display's socket accepts connections;
#   - exports DISPLAY, GDK_BACKEND=x11 and XDG_SESSION_TYPE=x11 and unsets WAYLAND_DISPLAY. This holds for the whole
#     script; its children are the windows, docker, node and the build, none of which needs the owner's session.
# The window needs no GPU: WebKitGTK renders in software on the virtual screen. The X server is a small process and is
# not run under scripts/run-limited.sh; the windows still are, as before.
E2E_NESTED_PID=""
E2E_NESTED_DIR=""

e2e_nested_stop() {
  if [ -n "$E2E_NESTED_PID" ]; then
    kill "$E2E_NESTED_PID" 2> /dev/null
    wait "$E2E_NESTED_PID" 2> /dev/null
  fi
  E2E_NESTED_PID=""
  [ -n "$E2E_NESTED_DIR" ] && rm -rf "$E2E_NESTED_DIR"
  E2E_NESTED_DIR=""
}

e2e_nested_start() {
  [ "${PARTNERIT_E2E_NESTED:-}" = 1 ] || return 0
  local server n sock i
  if command -v Xvnc > /dev/null 2>&1; then server=Xvnc
  elif command -v Xvfb > /dev/null 2>&1; then server=Xvfb
  else echo "FAIL: PARTNERIT_E2E_NESTED=1 needs Xvnc or Xvfb on PATH (neither is installed)"; exit 1
  fi
  E2E_NESTED_DIR="$(mktemp -d /tmp/partnerit-e2e-nested-XXXXXX)"
  for n in $(seq 100 199); do
    sock="/tmp/.X11-unix/X$n"
    if [ -e "$sock" ] || [ -e "/tmp/.X$n-lock" ]; then continue; fi
    if [ "$server" = Xvnc ]; then
      Xvnc ":$n" -geometry 1280x800 -depth 24 -SecurityTypes None -localhost -nolisten tcp -AlwaysShared \
        > "$E2E_NESTED_DIR/xserver.log" 2>&1 &
    else
      Xvfb ":$n" -screen 0 1280x800x24 -nolisten tcp > "$E2E_NESTED_DIR/xserver.log" 2>&1 &
    fi
    E2E_NESTED_PID=$!
    # Up to 10 s for the socket; an exited server (a lost race for the number, a busy VNC port) means the next number.
    for i in $(seq 100); do
      kill -0 "$E2E_NESTED_PID" 2> /dev/null || break
      [ -S "$sock" ] && break
      sleep 0.1
    done
    if [ -S "$sock" ] && kill -0 "$E2E_NESTED_PID" 2> /dev/null; then
      export DISPLAY=":$n" GDK_BACKEND=x11 XDG_SESSION_TYPE=x11
      unset WAYLAND_DISPLAY
      echo "# nested display :$n ($server, 1280x800x24); the windows do not appear on the desktop"
      return 0
    fi
    kill "$E2E_NESTED_PID" 2> /dev/null
    wait "$E2E_NESTED_PID" 2> /dev/null
    E2E_NESTED_PID=""
  done
  echo "FAIL: no nested display could be started ($server; log $E2E_NESTED_DIR/xserver.log)"
  exit 1
}
