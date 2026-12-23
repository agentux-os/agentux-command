#!/bin/sh
# Verifies Compose autonomous node sandbox flags and agentux-scaler.sh's docker
# driver lifecycle (state volume, 10002-readable enrollment token, sandbox
# permissions, online readiness check, and cleanup on failure/scale-down).
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
scaler="$root/deploy/nodes/scaler/agentux-scaler.sh"
compose="$root/deploy/nodes/compose.yaml"

bash -n "$scaler"
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "$scaler"
fi

# Compose autonomous node must have sandbox permissions without weakening confinement.
python3 - "$compose" <<'PY'
import sys

text = open(sys.argv[1]).read()
section = text.split("  agentux-node-1:", 1)[1]
for required in [
    'user: "10002:10002"',
    'read_only: true',
    'cap_drop: ["ALL"]',
    '"/dev/net/tun"',
    '"no-new-privileges:true"',
    '"unmask=/proc/*"',
]:
    assert required in section, f"missing {required!r} in compose.yaml agentux-node-1"
for forbidden in ["privileged: true", "seccomp=unconfined", "seccomp:unconfined", "label=disable", "label:disable"]:
    assert forbidden not in section, f"forbidden {forbidden!r} in compose.yaml agentux-node-1"
PY

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/mock-docker" <<'SH'
#!/bin/sh
set -eu
echo "$*" >> "$MOCK_LOG"
case "${1:-}" in
    --version)
        echo "${MOCK_VERSION:-podman version 5.0.0}"
        ;;
    secret)
        if [ "${2:-}" = "create" ]; then
            cat > "$MOCK_SECRETS/${3}"
        elif [ "${2:-}" = "rm" ]; then
            rm -f "$MOCK_SECRETS/${3}"
        fi
        ;;
    run)
        case " $* " in *" --rm "*) cat > "$MOCK_STATE/volume-token"; exit 0 ;; esac
        name=""
        prev=""
        for arg in "$@"; do
            if [ "$prev" = "--name" ]; then
                name="$arg"
            fi
            prev="$arg"
        done
        if [ "${MOCK_CRASH:-0}" = "1" ]; then
            echo "false" > "$MOCK_STATE/running-$name"
        else
            echo "true" > "$MOCK_STATE/running-$name"
            node_id="${name#agentux-node-}"
            echo "$node_id" > "$MOCK_STATE/online-node"
        fi
        echo "cid-$name"
        ;;
    inspect)
        name=""
        for arg in "$@"; do name="$arg"; done
        cat "$MOCK_STATE/running-$name" 2>/dev/null || echo "false"
        ;;
    exec)
        case "$*" in *bwrap*) [ "${MOCK_CRASH:-0}${MOCK_NO_SANDBOX:-0}" = 00 ] ;; esac
        ;;
    logs)
        echo "mock container crashed on boot"
        ;;
    stop|rm|volume)
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
SH
chmod +x "$work/mock-docker"

mkdir -p "$work/bin" "$work/secrets" "$work/state" "$work/scaler-state"
ln -s "$work/mock-docker" "$work/bin/docker"
printf 'tok-enroll-test\n' > "$work/service-token"
chmod 0400 "$work/service-token"
printf 'agents:\n  isolation: required\n' > "$work/node-policy.yaml"
: > "$work/docker.log"

python3 - "$work" "$scaler" <<'PY'
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

work, scaler = sys.argv[1], sys.argv[2]
state_dir = os.path.join(work, "state")
online_file = os.path.join(state_dir, "online-node")
revoked = []
mode = {"action": "scale_up"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/v1/organizations/acme/capacity-queue":
            if mode["action"] != "scale_down":
                nodes = []
                if os.path.exists(online_file):
                    nid = open(online_file).read().strip()
                    nodes.append({"nodeId": nid, "status": "ready", "activeRuns": 0, "maxActiveRuns": 2, "ephemeral": True})
                self._send(200, {
                    "waitingCapacityRuns": 1,
                    "byRequirement": [{"nodeKind": "autonomous_container", "waitingRuns": 1}],
                    "nodes": {"autonomousContainer": {"online": 0}},
                    "autonomousNodes": nodes,
                })
            else:
                self._send(200, {
                    "waitingCapacityRuns": 0,
                    "byRequirement": [],
                    "nodes": {"autonomousContainer": {"online": 1}},
                    "autonomousNodes": [{"nodeId": "auto-1-1", "status": "ready", "activeRuns": 0, "maxActiveRuns": 2, "ephemeral": True}],
                })
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        if self.path == "/v1/enrollment-tokens":
            if mode["action"] == "no_token":
                self._send(403, {"error": "forbidden"})
                return
            self._send(200, {"tokens": [{"token": "auxe2_test_secret"}]})
            return
        if self.path.startswith("/v1/nodes/") and self.path.endswith("/revoke"):
            revoked.append(self.path.split("/")[3])
            self._send(200, {"ok": True})
            return
        self._send(404, {"error": "not found"})


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

base_env = os.environ.copy()
base_env.update({
    "PATH": f"{work}/bin:{base_env['PATH']}",
    "MOCK_LOG": f"{work}/docker.log",
    "MOCK_SECRETS": f"{work}/secrets",
    "MOCK_STATE": state_dir,
    "SCALER_COMMAND_URL": f"http://127.0.0.1:{port}",
    "SCALER_ORG_ID": "acme",
    "SCALER_SERVICE_TOKEN_FILE": f"{work}/service-token",
    "SCALER_DRIVER": "docker",
    "SCALER_NODE_IMAGE": "ghcr.io/agentux-os/agentux-node:0.5.7",
    "SCALER_POLICY_FILE": f"{work}/node-policy.yaml",
    "SCALER_STATE_DIR": f"{work}/scaler-state",
    "SCALER_MIN_NODES": "0",
    "SCALER_MAX_NODES": "2",
    "SCALER_MAX_SCALE_UP_STEP": "1",
    "SCALER_COOLDOWN_SECONDS": "0",
    "SCALER_SCALE_DOWN_IDLE_SECONDS": "0",
    "SCALER_START_TIMEOUT_SECONDS": "5",
})

try:
    # 1. Successful scale-up via Podman-backed docker shim.
    res = subprocess.run([scaler, "--once"], env=base_env, capture_output=True, text=True)
    assert res.returncode == 0, f"scale-up failed: {res.stderr}"
    log = open(f"{work}/docker.log").read()
    assert "secret create agentux-node-auto-" in log, log
    assert "--device /dev/net/tun" in log, log
    assert "--security-opt unmask=/proc/*" in log, log
    assert ":/var/lib/agentux-node" in log, log
    assert "target=/run/secrets/agentux-node-enrollment-token,uid=10002,gid=10002,mode=0400" in log, log
    assert "secret rm agentux-node-auto-" in log, log
    assert "started and verified online" in res.stderr, res.stderr

    # 2. Crashing container is cleaned up and causes non-zero exit.
    open(f"{work}/docker.log", "w").close()
    if os.path.exists(online_file):
        os.remove(online_file)
    crash_env = base_env.copy()
    crash_env["MOCK_CRASH"] = "1"
    res = subprocess.run([scaler, "--once"], env=crash_env, capture_output=True, text=True)
    assert res.returncode != 0, "expected failure when container crashes"
    log = open(f"{work}/docker.log").read()
    assert "rm -f agentux-node-auto-" in log, log
    assert "volume rm -f agentux-node-auto-" in log, log
    assert "secret rm agentux-node-auto-" in log, log
    assert "exited before coming online" in res.stderr, res.stderr

    # 3. Docker Engine: the token goes to the node's volume through stdin, and
    # the node can restart without it.
    engine = {**base_env, "MOCK_VERSION": "Docker version 29.1.0"}
    seccomp = os.path.join(os.path.dirname(scaler), "../seccomp.json")

    def scale(env):
        open(f"{work}/docker.log", "w").close()
        if os.path.exists(online_file):
            os.remove(online_file)
        res = subprocess.run([scaler, "--once"], env=env, capture_output=True, text=True)
        return res, open(f"{work}/docker.log").read()

    res, log = scale(engine)
    assert res.returncode == 0, f"scale-up failed: {res.stderr}"
    assert open(f"{state_dir}/volume-token").read().strip() == "auxe2_test_secret"
    assert "auxe2_" not in log + res.stderr, "the token is on a command line or in the log"
    run = next(line for line in log.splitlines() if line.startswith("run -d "))
    for want in ["--security-opt systempaths=unconfined", "--security-opt seccomp=" + seccomp, "--cap-drop ALL",
                 "--security-opt no-new-privileges:true", "--device /dev/net/tun", "AGENTUX_NODE_MAX_ACTIVE_RUNS=2",
                 "AGENTUX_NODE_TOKEN_FILE=/var/lib/agentux-node/enrollment-token"]:
        assert want in run, f"missing {want!r} in {run}"
    assert "rm -f /var/lib/agentux-node/enrollment-token" in log, "the spent token stays"
    assert "update --restart unless-stopped agentux-node-auto-" in log, log

    # 4. A node that can't sandbox its agents doesn't count as started.
    for env in (engine, base_env):
        res, log = scale({**env, "MOCK_NO_SANDBOX": "1"})
        assert res.returncode != 0 and "can't be sandboxed" in res.stderr, res.stderr
        assert "volume rm -f agentux-node-auto-" in log, log

    # 5. Without a token no container is made.
    mode["action"] = "no_token"
    res, log = scale(engine)
    assert res.returncode != 0 and "issued no enrollment token" in res.stderr, res.stderr
    assert "run " not in log, log

    # The profile is Docker's own and one more rule.
    profile = json.load(open(seccomp))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["syscalls"][-1]["names"] == ["clone", "mount", "pivot_root", "setns", "umount2", "unshare"]

    # 6. Scale-down removes container, volume, secret, and revokes node.
    mode["action"] = "scale_down"
    os.makedirs(f"{work}/scaler-state/idle", exist_ok=True)
    with open(f"{work}/scaler-state/idle/auto-1-1", "w") as f:
        f.write("0\n")
    open(f"{work}/docker.log", "w").close()
    res = subprocess.run([scaler, "--once"], env=base_env, capture_output=True, text=True)
    assert res.returncode == 0, f"scale-down failed: {res.stderr}"
    log = open(f"{work}/docker.log").read()
    assert "stop -t 120 agentux-node-auto-1-1" in log, log
    assert "rm -f agentux-node-auto-1-1" in log, log
    assert "volume rm -f agentux-node-auto-1-1" in log, log
    assert "secret rm agentux-node-auto-1-1-enrollment-token" in log, log
    assert "auto-1-1" in revoked, revoked
finally:
    server.shutdown()
PY

echo "nodes-scaler-compose: ok"
