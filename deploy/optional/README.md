# Optional OpenBao Agent integration

AgentUX Command does not talk to OpenBao directly. Per
[agentux ADR 0030](https://github.com/agentux-os/agentux/blob/main/docs/adr/0030-command-secrets-through-openbao.md),
an optional **OpenBao Agent** container runs next to Command, authenticates to
your organization's OpenBao server, and renders secrets to files that Command
already reads (and, with phase 2 `*_FILE` variables, reloads automatically).

No OpenBao server is shipped in the bundle. Organizations bring their own.

## Files in this directory

- `openbao-agent.container` — optional Podman Quadlet (`User=10001:10001`,
  read-only rootfs, no capabilities).
- `openbao-agent.hcl.example` — AppRole auto-auth (plus commented cert auth)
  and safe template definitions.
- `openbao-command-dropin.conf.example` — drop-in mounting the rendered
  directories read-only into `agentux-command.container`.

## Why these files stay outside `deploy/quadlet/`

On AgentUX OS, `profile-command` requires every Podman secret referenced by
`Secret=` in `deploy/quadlet/*.container`, and removes any `agentux-command*`
unit in its directory that the bundle does not ship. Keeping this unit in
`deploy/optional/` and naming it `openbao-agent.container` ensures
workstation and default single-host deployments never need OpenBao secrets and
re-applying the profile never deletes the agent.

Install it outside `/etc/containers/systemd/agentux-command/` (for example
`/etc/containers/systemd/openbao-agent.container`).

## Template safety rules

Every `template` block in `openbao-agent.hcl.example` follows four rules:

1. **`perms = "0600"`** (or `"0640"` when sharing by group). Without `perms`,
   OpenBao Agent creates files world-readable (`0644`).
2. **`backup = false`**. By default OpenBao Agent keeps the previous secret
   next to the file as `.bak`.
3. **Directory bind mounts only.** OpenBao Agent writes via a temporary file,
   `fsync`, and atomic rename, changing the inode. A single-file bind mount
   would stay pinned to the deleted inode after rotation.
4. **One `pkiCert` bundle for TLS.** A single template renders certificate,
   issuing CA chain, and private key into `/run/agentux/openbao/tls/command.pem`.
   Point **both** `AGENTUX_COMMAND_TLS_CERT_FILE` and
   `AGENTUX_COMMAND_TLS_KEY_FILE` at that file. Using two separate `pkiCert`
   templates would issue two mismatched certificates.

## Least-privilege OpenBao policy example

```hcl
path "secret/data/agentux-command/*" {
  capabilities = ["read"]
}

path "pki_int/issue/agentux-command" {
  capabilities = ["update"]
}
```

## Setup

```sh
sudo install -d -o 10001 -g 10001 -m 0750 /etc/agentux/openbao-agent
sudo install -d -o 10001 -g 10001 -m 0700 \
  /run/agentux/openbao \
  /run/agentux/openbao/tls \
  /run/agentux/openbao/channels \
  /run/agentux/openbao/a2a \
  /run/agentux/openbao/secrets

sudo cp deploy/optional/openbao-agent.hcl.example /etc/agentux/openbao-agent/agent.hcl
sudo chown 10001:10001 /etc/agentux/openbao-agent/agent.hcl
sudo chmod 0600 /etc/agentux/openbao-agent/agent.hcl

printf '%s' "$OPENBAO_ROLE_ID" | podman secret create openbao-role-id -
printf '%s' "$OPENBAO_SECRET_ID" | podman secret create openbao-secret-id -

sudo cp deploy/optional/openbao-agent.container /etc/containers/systemd/openbao-agent.container
sudo install -d /etc/containers/systemd/agentux-command.container.d
sudo cp deploy/optional/openbao-command-dropin.conf.example \
  /etc/containers/systemd/agentux-command.container.d/openbao.conf
sudo systemctl daemon-reload
sudo systemctl enable --now openbao-agent.service
```

Point `command.env` at the rendered files (removing the corresponding plain
environment variables, since each `VAR` / `VAR_FILE` pair is mutually
exclusive):

```sh
AGENTUX_COMMAND_TLS_CERT_FILE=/run/agentux/openbao/tls/command.pem
AGENTUX_COMMAND_TLS_KEY_FILE=/run/agentux/openbao/tls/command.pem
AGENTUX_COMMAND_CHANNEL_SECRETS_DIR=/run/agentux/openbao/channels
AGENTUX_COMMAND_A2A_SECRETS_DIR=/run/agentux/openbao/a2a
AGENTUX_COMMAND_OIDC_CLIENT_SECRET_FILE=/run/agentux/openbao/secrets/oidc-client-secret
AGENTUX_COMMAND_METRICS_TOKEN_FILE=/run/agentux/openbao/secrets/metrics-token
AGENTUX_COMMAND_EVENTS_TOKEN_FILE=/run/agentux/openbao/secrets/events-token
AGENTUX_COMMAND_NODE_TOKENS_FILE=/run/agentux/openbao/secrets/node-tokens
# PGPASSWORD_FILE=/run/agentux/openbao/secrets/pgpassword
```

Ensure the OpenBao PKI root CA is installed in the system trust store of every
node and operator browser.

## Rotation timing and outage behavior

- **KV secrets:** OpenBao Agent re-fetches every `static_secret_render_interval`
  (`5m` by default). Command reloads channel secrets, A2A peer secrets, TLS
  certificates, `AGENTUX_COMMAND_OIDC_CLIENT_SECRET_FILE`,
  `AGENTUX_COMMAND_METRICS_TOKEN_FILE`, `AGENTUX_COMMAND_EVENTS_TOKEN_FILE`,
  and `AGENTUX_COMMAND_NODE_TOKENS_FILE` automatically on change with no
  restart.
- **PostgreSQL password:** `PGPASSWORD_FILE` is read when creating the
  connection pool; rotating it requires restarting Command (dynamic database
  credentials are a separate decision).
- **Malformed reloads:** If a rendered file becomes unreadable, empty, or
  invalid (for example a metrics token shorter than 32 bytes), Command logs a
  message without secret contents and keeps the previous valid value.
- **OpenBao unreachable:** OpenBao Agent keeps the last rendered files and
  retries. Command continues serving with its current secrets until OpenBao
  recovers; rotations wait.

## Unseal recommendations for self-hosted OpenBao

1. Prefer an HSM over PKCS#11 or a KMIP server where available.
2. Otherwise use `transit` auto-unseal from a separate OpenBao cluster.
3. For small installations, use Shamir with a written unseal procedure.
4. Never place a static unseal key on the same host as OpenBao.
