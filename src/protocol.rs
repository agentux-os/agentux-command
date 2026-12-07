//! AUXP messages from nodes. The contract, its checks and the params Command
//! reads come from the shared `auxp` crate (agentux-protocol), which the
//! node gateway uses too.

use serde::Deserialize;
use serde_json::Value;

pub use auxp::methods::is_event;
pub use auxp::{PROTOCOL_VERSION, Params};

/// A node's message as Command reads it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Message {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub params: Params,
}

/// Checks a raw message against AUXP and reads it.
pub fn read(raw: &[u8]) -> Result<Message, String> {
    let mut value: Value = serde_json::from_slice(raw).map_err(|_| "invalid JSON".to_string())?;
    accept_legacy_heartbeat_status(&mut value);
    auxp::validate(&value)?;
    serde_json::from_value(value).map_err(|e| format!("invalid message: {e}"))
}

/// Nodes built before AUXP defined heartbeat states (agentux-core through
/// 76a8476) report `status: "online"`. AUXP now allows only `ready`,
/// `draining` and `error`; `online` meant the node was taking work, which is
/// `ready`. Heartbeat status is informational (presence comes from when the
/// node was last heard), so mapping it keeps those nodes connected.
fn accept_legacy_heartbeat_status(value: &mut Value) {
    if value.get("method").and_then(Value::as_str) != Some("node.heartbeat") {
        return;
    }
    if let Some(status) = value.pointer_mut("/params/status")
        && status == "online"
    {
        *status = Value::from("ready");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_online_heartbeats_read_as_ready_and_unknown_states_stay_refused() {
        let heartbeat = |status: &str| {
            json!({"jsonrpc": "2.0", "method": "node.heartbeat", "params": {
                "protocolVersion": "v1", "organizationId": "org-1", "nodeId": "node-1",
                "messageId": "m", "occurredAt": "2026-10-15T12:00:00Z", "status": status,
                "capacity": {"activeRuns": 0, "waitingForHuman": 0},
            }})
            .to_string()
        };
        assert_eq!(
            read(heartbeat("online").as_bytes()).unwrap().method,
            "node.heartbeat"
        );
        assert!(read(heartbeat("ready").as_bytes()).is_ok());
        assert!(read(heartbeat("asleep").as_bytes()).is_err());
    }

    #[test]
    fn reads_valid_messages_and_refuses_the_rest() {
        let hello = json!({"jsonrpc": "2.0", "id": "h", "method": "node.hello", "params": {
            "protocolVersion": "v1", "organizationId": "org-1", "nodeId": "node-1", "messageId": "m",
            "occurredAt": "2026-10-15T12:00:00Z", "capabilities": ["run.start"], "agentuxVersion": "0.5.0",
            "supportedProtocolVersions": ["v1"],
        }});
        let message = read(hello.to_string().as_bytes()).unwrap();
        assert_eq!(message.method, "node.hello");
        assert_eq!(message.params.node_id, "node-1");
        assert_eq!(message.id, Some(json!("h")));
        assert_eq!(read(b"{").unwrap_err(), "invalid JSON");
        assert!(
            read(
                json!({"jsonrpc": "2.0", "method": "node.secret", "params": {}})
                    .to_string()
                    .as_bytes()
            )
            .is_err()
        );
    }
}
