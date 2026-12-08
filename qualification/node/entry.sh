#!/bin/sh
# Starts agentuxd with scripted agents, registers the staging project, enrolls
# once (the token comes from $AGENTUX_NODE_TOKEN and is not kept), and runs
# the gateway in the foreground. A restart reuses the enrollment and outbox.
set -eu
export XDG_RUNTIME_DIR="$HOME/.run"
mkdir -p "$XDG_RUNTIME_DIR"
aux daemon --auto-approve-permissions --fake-agents >>"$HOME/agentuxd.log" 2>&1 &
socket="$XDG_RUNTIME_DIR/agentux/agentuxd.sock"
for _ in $(seq 100); do [ -S "$socket" ] && break; sleep 0.1; done
[ -S "$socket" ] || { echo "agentuxd did not start" >&2; tail -20 "$HOME/agentuxd.log" >&2; exit 1; }

# The project missions name: a local repository whose origin is the URL
# Command sends, so no network clone is needed.
project="$HOME/src/app"
if [ ! -d "$project/.git" ]; then
    mkdir -p "$project"
    cd "$project"
    git init --quiet -b main
    cat > agentux.yaml <<'YAML'
version: 1
roles:
  planner: {harness: claude-code}
  implementer: {harness: claude-code}
  reviewer: {harness: claude-code}
checks:
  - {name: test, run: "true", timeout: 1m}
pipeline:
  - {step: plan, role: planner, approve: true}
  - {step: implement, role: implementer}
  - {step: gate, checks: [test], on_fail: implement, max_attempts: 2}
  - {step: review, role: reviewer, on_changes_requested: implement, max_rounds: 1}
YAML
    echo "# staging" > README.md
    git add -A
    git -c user.name=staging -c user.email=staging@example.invalid commit --quiet -m start
    git remote add origin "${AGENTUX_STAGING_REPOSITORY:-https://example.invalid/acme/app.git}"
    cd "$HOME"
fi
python3 - "$socket" "$project" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "projects.register", "params": {"path": sys.argv[2]}}) + "\n").encode())
answer = json.loads(s.makefile().readline())
if "error" in answer: sys.exit(f"projects.register: {answer['error']}")
PY

if [ ! -f "$HOME/.config/agentux/node.json" ]; then
    : "${AGENTUX_COMMAND_URL:?}" "${AGENTUX_NODE_TOKEN:?}"
    aux node enroll "$AGENTUX_COMMAND_URL" ${AGENTUX_NODE_NAME:+--node-id "$AGENTUX_NODE_NAME"}
fi
unset AGENTUX_NODE_TOKEN
exec aux node gateway
