#!/usr/bin/env bash
# Runs in the container of tests/e2e-airgap.sh, which has no network: a home without any login, the model of the person's own as each CLI's
# documentation says to set it, then the launch through PartnerIT. $1: the CLI. Environment: DRIVER, AIRGAP (this directory).
set -u
cli=$1; st=/out/$cli; model=()
mkdir -p "$HOME/.copilot" "$HOME/.codex" "$HOME/.config/opencode"
case $cli in
  copilot)
    cat > "$HOME/.copilot/providers.json" <<'J'
{"providers":[{"id":"local","name":"local","type":"openai","baseUrl":"http://127.0.0.1:9911/v1"}],"models":[{"id":"standin","provider":"local","maxPromptTokens":100000}]}
J
    export COPILOT_OFFLINE=true; model=(--model local/standin)
    status='partnerit-partnerit_status {}'; shell='bash {"command":"cat notes.txt","description":"read"}' ;;
  codex)
    printf '%s\n' 'model = "standin"' 'model_provider = "own"' '[model_providers.own]' 'name = "own"' 'base_url = "http://127.0.0.1:9911/v1"' \
      'wire_api = "responses"' > "$HOME/.codex/config.toml"
    status='mcp__partnerit/partnerit_status {}'; shell='exec_command {"cmd":"cat notes.txt"}' ;;
  opencode)
    cat > "$HOME/.config/opencode/opencode.json" <<'J'
{"model":"own/standin","provider":{"own":{"npm":"@ai-sdk/openai-compatible","name":"own","options":{"baseURL":"http://127.0.0.1:9911/v1"},
 "models":{"standin":{"name":"standin","limit":{"context":100000,"output":8000}}}}}}
J
    status='partnerit_partnerit_status {}'; shell='shell {"command":"cat notes.txt","description":"read"}' ;;
esac
python3 "$AIRGAP/standin.py" 9911 "$st/model.jsonl" 2> "$st/standin.err" &
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/9911) 2> /dev/null && break; sleep 0.1; done
ls /sys/class/net > "$st/interfaces"
echo hello > notes.txt
"$DRIVER" run --user-config --timeout-s 50 "${model[@]}" --cli "$cli" --state "$st/state" --workdir "$PWD" --prompt "This is a scripted test.
TOOL $status
TOOL $shell" > "$st/driver.out" 2> "$st/driver.err"
