#!/usr/bin/env bash
# Entry point of the container of the antigravity cases (tests/e2e-agents.sh): a fake account whose Antigravity CLI has the stand-in model as its own
# (a fake key, the model's address in GOOGLE_GEMINI_BASE_URL, no network), the stand-in itself, then the command given. $1: the case directory.
set -eu
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
state="$1"; shift
mkdir -p "$HOME/.gemini/antigravity-cli/cache"
# Without these three keys the first screen waits for the onboarding.
echo '{"consumerOnboardingComplete": true, "enterpriseOnboardingComplete": true, "onboardingComplete": true}' > "$HOME/.gemini/antigravity-cli/cache/onboarding.json"
echo '{"modelProvider": "gemini"}' > "$HOME/.gemini/antigravity-cli/settings.json"
# Files of the person's own, for the cases that need them: hooks (AGY_HOOKS_FILE) and agy's shared settings with rules (AGY_CONFIG_FILE).
[ -z "${AGY_HOOKS_FILE:-}" ] || cp "$AGY_HOOKS_FILE" "$HOME/.gemini/antigravity-cli/hooks.json"
if [ -n "${AGY_CONFIG_FILE:-}" ]; then mkdir -p "$HOME/.gemini/config"; cp "$AGY_CONFIG_FILE" "$HOME/.gemini/config/config.json"; fi
python3 "$here/standin.py" 9911 "$state/model.jsonl" 2> "$state/standin.err" &
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/9911) 2> /dev/null && break; sleep 0.1; done
exec "$@"
