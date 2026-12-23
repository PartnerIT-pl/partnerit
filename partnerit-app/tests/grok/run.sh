#!/usr/bin/env bash
# Entry point of the container of the grok cases (tests/e2e-agents.sh): a fake account whose Grok Build has the stand-in model as its own,
# the stand-in itself, then the command given. $1: the case directory.
set -eu
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
state="$1"; shift
mkdir -p "$HOME/.grok"
cat > "$HOME/.grok/config.toml" <<'T'
[models]
default = "standin"
[model.standin]
model = "standin"
base_url = "http://127.0.0.1:9911/v1"
api_key = "fake-key-not-real"
api_backend = "chat_completions"
context_window = 100000
T
python3 "$here/standin.py" 9911 "$state/model.jsonl" 2> "$state/standin.err" &
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/9911) 2> /dev/null && break; sleep 0.1; done
exec "$@"
