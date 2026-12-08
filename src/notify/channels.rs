//! Sending a channel's messages. Each kind renders the same [`Notice`]s:
//! Slack (an incoming webhook, Block Kit), Microsoft Teams (a Workflows
//! webhook, an Adaptive Card), e-mail (SMTP over TLS) and a generic
//! webhook (JSON signed with HMAC-SHA256).
//!
//! A channel's secret is a file in the secrets directory, named by the
//! channel's `secret`, read at every send: replacing the file rotates the
//! secret without a restart. Secrets, webhook URLs included, never appear
//! in errors or logs.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Channel, Kind, Notice, safe_secret_name};

/// Sends messages to channels.
#[async_trait]
pub trait Sender: Send + Sync {
    /// Sends `notices` as one message (a digest when there are several);
    /// `delivery_id` is stable across retries.
    async fn send(
        &self,
        channel: &Channel,
        delivery_id: &str,
        notices: &[Notice],
    ) -> Result<(), String>;
}

/// The real channels, with secrets from `secrets_dir`.
pub struct Channels {
    secrets_dir: Option<PathBuf>,
    http: reqwest::Client,
}

impl Channels {
    pub fn new(secrets_dir: Option<PathBuf>) -> Self {
        Self {
            secrets_dir,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("an HTTP client"),
        }
    }

    async fn secret(&self, channel: &Channel) -> Result<String, String> {
        let Some(dir) = &self.secrets_dir else {
            return Err(
                "no secrets directory is configured (AGENTUX_COMMAND_CHANNEL_SECRETS_DIR)".into(),
            );
        };
        if !safe_secret_name(&channel.secret) {
            return Err(format!("channel {}: invalid secret name", channel.id));
        }
        tokio::fs::read_to_string(dir.join(&channel.secret))
            .await
            .map(|s| s.trim().to_string())
            .map_err(|e| {
                format!(
                    "channel {}: secret {:?} cannot be read: {}",
                    channel.id,
                    channel.secret,
                    e.kind()
                )
            })
    }

    async fn post(
        &self,
        channel: &Channel,
        url: &str,
        body: &Value,
        headers: &[(&str, String)],
    ) -> Result<(), String> {
        let parsed = url::Url::parse(url)
            .map_err(|_| format!("channel {}: its secret is not a URL", channel.id))?;
        if parsed.scheme() != "https" {
            return Err(format!(
                "channel {}: the webhook URL must be https",
                channel.id
            ));
        }
        let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let mut request = self
            .http
            .post(parsed)
            .header("Content-Type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let response = request.body(bytes).send().await.map_err(|e| {
            format!(
                "channel {}: {} webhook unreachable: {}",
                channel.id,
                channel.kind.as_str(),
                e.without_url()
            )
        })?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!(
                "channel {}: {} webhook answered {}",
                channel.id,
                channel.kind.as_str(),
                response.status().as_u16()
            ))
        }
    }
}

/// A generic webhook's secret file.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebhookSecret {
    url: String,
    signing_key: String,
}

/// An e-mail channel's secret file.
#[derive(Deserialize)]
struct SmtpSecret {
    /// `smtps://user:password@host:465` or `smtp://user:password@host:587?tls=required`.
    url: String,
    from: String,
}

#[async_trait]
impl Sender for Channels {
    async fn send(
        &self,
        channel: &Channel,
        delivery_id: &str,
        notices: &[Notice],
    ) -> Result<(), String> {
        let secret = self.secret(channel).await?;
        match channel.kind {
            Kind::Slack => self.post(channel, &secret, &slack(notices), &[]).await,
            Kind::Teams => self.post(channel, &secret, &teams(notices), &[]).await,
            Kind::Webhook => {
                let secret: WebhookSecret = serde_json::from_str(&secret).map_err(|_| {
                    format!(
                        "channel {}: its secret must be JSON with url and signingKey",
                        channel.id
                    )
                })?;
                let body = webhook(delivery_id, notices);
                let timestamp = chrono::Utc::now().timestamp().to_string();
                let signature = sign(
                    secret.signing_key.as_bytes(),
                    &timestamp,
                    &serde_json::to_vec(&body).map_err(|e| e.to_string())?,
                );
                self.post(
                    channel,
                    &secret.url,
                    &body,
                    &[
                        ("Idempotency-Key", delivery_id.to_string()),
                        ("X-AgentUX-Timestamp", timestamp),
                        ("X-AgentUX-Signature", signature),
                    ],
                )
                .await
            }
            Kind::Email => {
                let secret: SmtpSecret = serde_json::from_str(&secret).map_err(|_| {
                    format!(
                        "channel {}: its secret must be JSON with url and from",
                        channel.id
                    )
                })?;
                send_email(channel, &secret, delivery_id, notices).await
            }
        }
    }
}

async fn send_email(
    channel: &Channel,
    secret: &SmtpSecret,
    delivery_id: &str,
    notices: &[Notice],
) -> Result<(), String> {
    use lettre::message::{Mailbox, Message, header::ContentType};
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

    let from: Mailbox = secret
        .from
        .parse()
        .map_err(|_| format!("channel {}: from is not an address", channel.id))?;
    let (subject, body) = email(notices);
    let mut builder = Message::builder()
        .from(from)
        .subject(subject)
        .message_id(Some(format!("<{delivery_id}@agentux-command>")))
        .header(ContentType::TEXT_PLAIN);
    for address in &channel.to {
        let to: Mailbox = address
            .parse()
            .map_err(|_| format!("channel {}: {address:?} is not an address", channel.id))?;
        builder = builder.to(to);
    }
    let message = builder
        .body(body)
        .map_err(|e| format!("channel {}: {e}", channel.id))?;
    // The URL holds the SMTP password: errors never repeat it.
    let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(&secret.url)
        .map_err(|_| {
            format!(
                "channel {}: the SMTP URL in its secret is invalid",
                channel.id
            )
        })?
        .timeout(Some(Duration::from_secs(20)))
        .build();
    transport.send(message).await.map(|_| ()).map_err(|e| {
        let kind = if e.is_permanent() {
            "refused the message"
        } else if e.is_transient() {
            "failed for now"
        } else {
            "could not be reached"
        };
        format!("channel {}: the SMTP server {kind}", channel.id)
    })
}

/// `v1=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
pub fn sign(key: &[u8], timestamp: &str, body: &[u8]) -> String {
    let mut message = Vec::with_capacity(timestamp.len() + 1 + body.len());
    message.extend_from_slice(timestamp.as_bytes());
    message.push(b'.');
    message.extend_from_slice(body);
    format!("v1={}", hex::encode(hmac_sha256(key, &message)))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

fn heading(notices: &[Notice]) -> String {
    match notices {
        [one] => one.title.clone(),
        many => format!("{} AgentUX notifications", many.len()),
    }
}

/// Slack's mrkdwn treats `&`, `<` and `>` as markup.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A Slack incoming-webhook message (Block Kit).
pub fn slack(notices: &[Notice]) -> Value {
    let mut blocks = Vec::new();
    for notice in notices {
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": format!("*{}*", slack_escape(&notice.title))},
        }));
        if !notice.facts.is_empty() {
            blocks.push(json!({
                "type": "section",
                "fields": notice.facts.iter().take(10).map(|(label, value)| json!({
                    "type": "mrkdwn",
                    "text": format!("*{}*\n{}", slack_escape(label), slack_escape(value)),
                })).collect::<Vec<_>>(),
            }));
        }
        let mut buttons: Vec<Value> = notice
            .actions
            .iter()
            .map(|action| {
                let mut button = json!({
                    "type": "button",
                    "text": {"type": "plain_text", "text": action.label},
                    "url": action.url,
                });
                match action.label.as_str() {
                    "Approve" => button["style"] = json!("primary"),
                    "Reject" => button["style"] = json!("danger"),
                    _ => {}
                }
                button
            })
            .collect();
        if let Some(url) = &notice.office_url {
            buttons.push(json!({
                "type": "button",
                "text": {"type": "plain_text", "text": "Open in Office"},
                "url": url,
            }));
        }
        if !buttons.is_empty() {
            blocks.push(json!({"type": "actions", "elements": buttons}));
        }
        blocks.push(json!({"type": "divider"}));
    }
    blocks.pop();
    json!({"text": heading(notices), "blocks": blocks})
}

/// A Microsoft Teams Workflows-webhook message: an Adaptive Card.
pub fn teams(notices: &[Notice]) -> Value {
    let mut body = Vec::new();
    let mut actions = Vec::new();
    for notice in notices {
        body.push(json!({
            "type": "TextBlock", "text": notice.title, "weight": "Bolder", "wrap": true,
        }));
        if !notice.facts.is_empty() {
            body.push(json!({
                "type": "FactSet",
                "facts": notice.facts.iter().map(|(title, value)| json!({"title": title, "value": value})).collect::<Vec<_>>(),
            }));
        }
        // A card's actions are its own: a digest's links go in the text.
        if notices.len() == 1 {
            for action in &notice.actions {
                actions.push(
                    json!({"type": "Action.OpenUrl", "title": action.label, "url": action.url}),
                );
            }
            if let Some(url) = &notice.office_url {
                actions
                    .push(json!({"type": "Action.OpenUrl", "title": "Open in Office", "url": url}));
            }
        }
    }
    if notices.len() > 1
        && let Some(url) = notices.iter().find_map(|n| n.office_url.clone())
    {
        actions.push(json!({"type": "Action.OpenUrl", "title": "Open in Office", "url": url}));
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
                "actions": actions,
            },
        }],
    })
}

/// An e-mail's subject and plain-text body.
pub fn email(notices: &[Notice]) -> (String, String) {
    let mut body = String::new();
    for notice in notices {
        body.push_str(&notice.title);
        body.push('\n');
        for (label, value) in &notice.facts {
            body.push_str(&format!("  {label}: {value}\n"));
        }
        for action in &notice.actions {
            body.push_str(&format!("\n{}: {}\n", action.label, action.url));
        }
        if let Some(url) = &notice.office_url {
            body.push_str(&format!("\nOpen in Office: {url}\n"));
        }
        body.push('\n');
    }
    body.push_str(
        "Deciding through a link asks you to sign in to AgentUX Command, and works once.\n",
    );
    (format!("[AgentUX] {}", heading(notices)), body)
}

/// A generic webhook's JSON body.
pub fn webhook(delivery_id: &str, notices: &[Notice]) -> Value {
    json!({
        "schemaVersion": "agentux-notification.v1",
        "deliveryId": delivery_id,
        "notices": notices,
    })
}

#[cfg(test)]
mod tests {
    use super::super::Action;
    use super::*;

    fn notice() -> Notice {
        Notice {
            organization_id: "acme".into(),
            event_id: "e1".into(),
            event_type: "approval.requested".into(),
            title: "Approval needed: <deploy> & go".into(),
            facts: vec![("Run".into(), "r1".into())],
            occurred_at: "2026-12-08T12:00:00Z".into(),
            office_url: Some("https://c.example.com/office/".into()),
            actions: vec![
                Action {
                    label: "Approve".into(),
                    url: "https://c.example.com/v1/approval-links/a".into(),
                },
                Action {
                    label: "Reject".into(),
                    url: "https://c.example.com/v1/approval-links/b".into(),
                },
            ],
        }
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        // RFC 4231, test case 2.
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than a block.
        assert_eq!(
            hex::encode(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert_eq!(
            sign(b"k", "1", b"{}"),
            format!("v1={}", hex::encode(hmac_sha256(b"k", b"1.{}")))
        );
    }

    #[test]
    fn slack_escapes_text_and_offers_the_actions_as_buttons() {
        let body = slack(&[notice()]);
        let text = body.to_string();
        assert!(text.contains("&lt;deploy&gt; &amp; go"), "{text}");
        let buttons = &body["blocks"][2]["elements"];
        assert_eq!(buttons[0]["style"], "primary");
        assert_eq!(buttons[1]["style"], "danger");
        assert_eq!(buttons[2]["text"]["text"], "Open in Office");
    }

    #[test]
    fn teams_sends_an_adaptive_card_with_open_url_actions() {
        let body = teams(&[notice()]);
        let card = &body["attachments"][0]["content"];
        assert_eq!(card["type"], "AdaptiveCard");
        assert_eq!(card["actions"][0]["type"], "Action.OpenUrl");
        assert_eq!(card["actions"].as_array().unwrap().len(), 3);
        let digest = teams(&[notice(), notice()]);
        assert_eq!(
            digest["attachments"][0]["content"]["actions"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "a digest links to Office only"
        );
    }

    #[test]
    fn email_has_the_links_in_plain_text() {
        let (subject, body) = email(&[notice()]);
        assert_eq!(subject, "[AgentUX] Approval needed: <deploy> & go");
        assert!(body.contains("Approve: https://c.example.com/v1/approval-links/a"));
        assert!(body.contains("sign in"));
    }

    #[tokio::test]
    async fn a_missing_secret_fails_without_saying_more() {
        let dir = std::env::temp_dir().join(format!("agentux-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let channels = Channels::new(Some(dir.clone()));
        let channel = Channel {
            id: "ops".into(),
            kind: Kind::Slack,
            secret: "absent".into(),
            to: Vec::new(),
        };
        let error = channels
            .send(&channel, "d1", &[notice()])
            .await
            .unwrap_err();
        assert!(error.contains("cannot be read"), "{error}");
        std::fs::write(dir.join("plain"), "http://hooks.example.com/secret-token").unwrap();
        let channel = Channel {
            secret: "plain".into(),
            ..channel
        };
        let error = channels
            .send(&channel, "d1", &[notice()])
            .await
            .unwrap_err();
        assert!(error.contains("must be https"), "{error}");
        assert!(!error.contains("secret-token"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
