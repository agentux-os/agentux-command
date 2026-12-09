# Notification channels and approval links

Command sends an organization's approval requests, failures and node
problems to the channels people already watch: Slack, Microsoft Teams,
e-mail, or any service that takes a signed webhook. An approval request can
be decided from the message, once, by a signed-in operator who may decide
it. (command#59)

## Configure an organization

Channels and routes are part of the organization's definition, so they are
reviewed, versioned and published like the rest of it:

```json
"notifications": {
  "channels": [
    {"id": "ops-slack", "kind": "slack", "secret": "acme-ops-slack"},
    {"id": "ops-teams", "kind": "teams", "secret": "acme-ops-teams"},
    {"id": "leads", "kind": "email", "secret": "acme-smtp", "to": ["lead@example.com"]},
    {"id": "pager", "kind": "webhook", "secret": "acme-pager"}
  ],
  "routes": [
    {"id": "approvals", "events": ["approval.requested"], "channels": ["ops-slack", "leads"]},
    {"id": "failures", "events": ["mission.run.failed", "mission.run.step_failed", "node.offline"],
     "channels": ["ops-teams"], "digest": "hourly",
     "quiet_hours": {"start": "22:00", "end": "07:00", "timezone": "America/Sao_Paulo"}},
    {"id": "alerts", "events": ["node.alert"], "channels": ["pager"]}
  ]
}
```

**Events a route can send**

| Event | When |
|---|---|
| `a2a.delegation.unresolved` | An external agent never confirmed that a task Command cancelled had ended |
| `approval.requested` | A mission's gate or a node's tool call or plan waits for a decision |
| `mission.run.failed` | A mission run failed |
| `mission.run.step_failed` | A step failed (it may still be retried) |
| `node.alert` | A node raised an alert (resolved alerts are not sent) |
| `node.offline` | A node that was online or degraded has not been heard from |

**Routing**

- **Channels per event:** an event goes to every channel its routes name, once per channel. The first route that names a channel decides its timing.
- **Quiet hours:** a route's messages wait until the quiet hours end, in the route's IANA time zone.
- **Digests:** `digest` gathers a route's messages into one per channel at the top of the next hour (`hourly`) or at midnight UTC (`daily`). Approval requests are always sent one by one.

## Channel secrets

- **Where secrets live:** a definition never holds a secret. Each channel's `secret` names a file in `AGENTUX_COMMAND_CHANNEL_SECRETS_DIR`, which Command reads at each send.
- **Rotation:** replace a file to rotate its secret without a restart or redeploy.
- **Logging:** errors name the channel and the HTTP status or SMTP outcome, never the URL or credentials.

| Kind | Secret file |
|---|---|
| `slack` | The incoming-webhook URL of a Slack app (`https://hooks.slack.com/services/…`) |
| `teams` | The URL of a Teams Workflows "When a Teams webhook request is received" flow that posts the card to a channel |
| `email` | JSON: `{"url": "smtps://user:password@smtp.example.com:465", "from": "AgentUX <agentux@example.com>"}` (or `smtp://…:587?tls=required`) |
| `webhook` | JSON: `{"url": "https://…", "signingKey": "…"}` |

Webhook URLs must be https, and redirects are not followed.

**Generic webhook format.**
- **Body:** `{"schemaVersion": "agentux-notification.v1", "deliveryId": …, "notices": [...]}`.
- **Headers:**
  - `Idempotency-Key: <deliveryId>`;
  - `X-AgentUX-Timestamp: <unix seconds>`;
  - `X-AgentUX-Signature: v1=<hex HMAC-SHA256 of "<timestamp>.<body>" with signingKey>`.
- **Checking the signature:** the receiver recomputes the signature, compares it in constant time, and refuses old timestamps.

## What a message says

A message says what is needed to act: the operation, mission, run, step and
node, and a link to Office. It never includes an approval's detail, tool
input, command line or any other payload, and each field is clipped to 300
characters.

**Slack and Teams** show the links as buttons; **e-mail** lists them as plain text.

## Deciding from a message

An approval request's message carries two links, Approve and Reject.

**Link security**
- **Tokens:** each link is a random 256-bit token, and Command keeps only its SHA-256.
- **Lifetime:** a link works for 24 hours, once. Using it also spends the other links of the same approval, in every channel.
- **Forged, expired or used links:** refused with a page that shows nothing about the approval.

**Opening a link** shows a confirmation page and decides nothing, so mail scanners that follow links cannot approve anything. Before the page shows the approval:
- **Sign-in:** the person signs in to Command with OIDC; a bearer token does not count.
- **Capability check:** they must hold `approval.decide` in the approval's organization. Someone without it is refused, even with a valid link.

**Confirming** posts from that page, and the same-origin check refuses posts from other sites. The decision then:
- is made as the signed-in operator, through the same path as a decision in Office;
- is idempotent, audited, and goes back to the node or advances the mission;
- records the channel. Office's approval and the `approval.resolved` event carry `decidedThrough`: `{"kind": "slack", "id": "ops-slack"}` for a link, `{"kind": "command"}` for Office, the console and the API.

Links need `AGENTUX_COMMAND_PUBLIC_URL`, since messages point at it. Without it, messages are sent without links.

## Delivery

**Durability.** The event log's transaction puts each event a route may send into an inbox, so a crash does not lose it.

**The worker** runs every 5 seconds against PostgreSQL. Each pass it:
1. routes inbox events by the organization's published definition;
2. mints the links of approval requests;
3. sends what is due.

**Retries.** A delivery is sent at least once. A failed send is retried with a backoff from 5 seconds doubling to 10 minutes for a day, then given up. A channel removed from the definition fails its pending deliveries.

**Inspecting deliveries.** `notification_deliveries` keeps each delivery's attempts, last error, and sent or failed time.

**Limits.**
- The memory store (the development server) does not send notifications.
- Interactive Slack and Teams buttons, which decide without opening Command, need an app registration per organization and are not supported. The links work in every channel.
