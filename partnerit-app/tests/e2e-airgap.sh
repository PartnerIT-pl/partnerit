#!/usr/bin/env bash
# An agent on a model of the person's own, on a computer without a network: OpenCode, Copilot CLI and Codex CLI are started through PartnerIT in
# containers with `--network none`, in a home that has no login, with a stand-in model on 127.0.0.1. The CLIs are the ones installed on this
# computer, mounted read-only; the person's own configuration and logins are not. Free: no account, no model call outside the container.
# Asserted on PartnerIT's audit log: the launch is guarded and the agent used PartnerIT's tools. (Grok Build and Antigravity CLI run the same way,
# without a network, in tests/e2e-agents.sh.)
# usage: [PARTNERIT_E2E_CLIS="opencode copilot codex"] bash tests/e2e-airgap.sh
set -u
APP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mktemp -d /tmp/partnerit-airgap-XXXXXX)"
IMAGE=debian:bookworm-slim
docker info > /dev/null 2>&1 || { echo "SKIP: docker is not available"; exit 0; }
"$APP/../scripts/run-limited.sh" cargo build --quiet --manifest-path "$APP/Cargo.toml" -p partnerit-test-driver || { echo "FAIL: build of the driver"; exit 1; }
trap 'docker rm -fv $(docker ps -aq --filter "name=^partnerit-airgap-.*-$$\$") > /dev/null 2>&1' EXIT

one() { # cli: prints PASS and FAIL lines
  local cli=$1 st="$OUT/$1" program mounts=()
  program="$(command -v "$cli")" || { echo "SKIP: $cli is not installed"; return; }
  program="$(readlink -f "$program")"
  # A CLI outside /usr (mise, npm in the home): its version's directory, at the same path. A launcher in a bin directory: the one above it.
  local dir; dir="$(dirname "$program")"; [ "$(basename "$dir")" = bin ] && dir="$(dirname "$dir")"
  case "$dir" in /usr|/usr/*) ;; *) mounts=(-v "$dir:$dir:ro") ;; esac
  mkdir -p "$st"
  timeout 100 docker run --rm --init --name "partnerit-airgap-$cli-$$" --network none --memory 3g --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:exec,mode=1777 --tmpfs "/work:exec,mode=1777" -v /usr:/usr:ro -v /etc/passwd:/etc/passwd:ro -v "$APP:$APP:ro" "${mounts[@]}" -v "$OUT:/out" \
    -e HOME=/tmp/home -e TERM=xterm-256color -e "DRIVER=$APP/target/debug/partnerit-test-driver" -e "AIRGAP=$APP/tests/airgap" \
    -e "PATH=$(dirname "$program"):/usr/bin:/bin" -w /work "$IMAGE" bash "$APP/tests/airgap/inside.sh" "$cli" > "$st/docker.log" 2>&1
  python3 -I - "$cli" "$st" <<'P'
import json, sys
cli, st = sys.argv[1:]
def read(name):
    try:
        return open(f"{st}/{name}").read()
    except OSError:
        return ""
def check(what, ok):
    print(f"{'PASS' if ok else 'FAIL'}: {cli}: {what}")
run = next((json.loads(l) for l in read("driver.out").splitlines() if l.startswith("{")), {})
audit = [json.loads(l) for l in read("state/audit.jsonl").splitlines()]
model = [json.loads(l) for l in read("model.jsonl").splitlines()]
check("the container has no network interface but loopback", read("interfaces").split() == ["lo"])
check("the agent ran to its end without a login", run.get("exit_code") == 0)
check("the launch is guarded", run.get("guarded") is True)
check("nothing in the launch warns of a missing login", run and not any("logged in" in w for w in run.get("warnings", [])))
check("the agent called PartnerIT's tool (audit log)", any("tool_call_finished" in json.dumps(r) and "partnerit_status" in json.dumps(r) for r in audit))
check("the model got the tool's answer", any('\\"guarded\\": true' in json.dumps(m["messages"]) or '\\"guarded\\":true' in json.dumps(m["messages"]) for m in model))
P
}
pids=()
for c in ${PARTNERIT_E2E_CLIS:-opencode copilot codex}; do one "$c" > "$OUT/$c.result" & pids+=($!); done
wait "${pids[@]}"
cat "$OUT"/*.result
if /usr/bin/grep -q '^FAIL' "$OUT"/*.result || ! /usr/bin/grep -qE '^(PASS|SKIP)' "$OUT"/*.result; then echo "the outputs are in $OUT"; exit 1; fi
rm -rf "$OUT"
