//! Outbound A2A delegation (command#71, agentux ADRs 0025 and 0029): the
//! peers an organization's published definition declares under
//! `a2a.peers`, the checks on the `delegate` steps that call them, and the
//! HTTPS client that reaches only addresses those rules allow.
//!
//! How a step moves is in [`crate::missions`]; this module holds the peer,
//! its checks and the transport.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

/// The A2A protocol version spoken to peers.
const VERSION: &str = "1.0";
/// The binding's media type.
const MEDIA_TYPE: &str = "application/a2a+json";
/// The longest answer read from a peer.
pub const MAX_RESPONSE: usize = 1 << 20;
/// The longest step instructions.
pub const MAX_INSTRUCTIONS: usize = 8 * 1024;
/// A step's deadline, by default and at most.
pub const DEFAULT_TIMEOUT_MINUTES: i64 = 60;
pub const MAX_TIMEOUT_MINUTES: i64 = 1440;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Settings an operator chose for outbound delegation.
#[derive(Debug, Clone)]
pub struct Config {
    /// Delegations in flight at once, per organization.
    pub max_in_flight: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_in_flight: 10 }
    }
}

/// A peer as the definition declares it.
#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    pub id: String,
    /// The A2A endpoint: `https://host[:port]/path`, without a trailing `/`.
    pub url: String,
    pub host: String,
    pub port: u16,
    pub skills: Vec<String>,
    /// The name of the file holding its bearer credential.
    pub secret: String,
    /// The private ranges an internal peer may resolve to.
    pub allowed: Vec<Cidr>,
}

/// The peer `id` of a definition, when it declares one that passes.
pub fn peer(document: &Value, id: &str) -> Option<Peer> {
    document["a2a"]["peers"]
        .as_array()?
        .iter()
        .find(|p| p["id"].as_str() == Some(id))
        .and_then(|p| parse_peer(p).ok())
}

fn parse_peer(raw: &Value) -> Result<Peer, String> {
    let id = raw["id"].as_str().unwrap_or_default().to_string();
    if !safe_id(&id) {
        return Err("id must be 1-64 letters, digits, '-', '_' or '.'".into());
    }
    let text = raw["url"].as_str().unwrap_or_default();
    let url = url::Url::parse(text).map_err(|_| "url is not a URL".to_string())?;
    if url.scheme() != "https" {
        return Err("url must be https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url must not carry credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("url must not have a query or fragment".into());
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(_) => return Err("url must name a host, not an IP address".into()),
        None => return Err("url has no host".into()),
    };
    let declared = match raw.get("port") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .ok_or("port must be 1-65535")?,
        ),
    };
    let port = url.port().unwrap_or(443);
    if port != 443 && declared != Some(port) {
        return Err(format!(
            "url uses port {port}: set \"port\": {port} to allow it"
        ));
    }
    let skills: Vec<String> = raw["skills"]
        .as_array()
        .map(|s| {
            s.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if skills.is_empty() || !skills.iter().all(|s| safe_id(s)) {
        return Err("skills must list the peer's skill ids this organization may call".into());
    }
    let secret = raw["secret"].as_str().unwrap_or_default().to_string();
    if !crate::notify::safe_secret_name(&secret) {
        return Err("secret must name a file: letters, digits, '.', '_' or '-'".into());
    }
    let mut allowed = Vec::new();
    for c in raw["allowed_cidrs"].as_array().into_iter().flatten() {
        let text = c.as_str().unwrap_or_default();
        let cidr = Cidr::parse(text).ok_or(format!("allowed_cidrs: {text:?} is not a CIDR"))?;
        if !cidr.is_private_range() {
            return Err(format!(
                "allowed_cidrs: {text} must be within a private range (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7)"
            ));
        }
        allowed.push(cidr);
    }
    let path = url.path().trim_end_matches('/');
    let authority = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(Peer {
        id,
        url: format!("https://{authority}{path}"),
        host,
        port,
        skills,
        secret,
        allowed,
    })
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// What a definition's peers and `delegate` steps get wrong.
pub fn problems(document: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut peers = std::collections::HashMap::new();
    match document["a2a"].get("peers") {
        None => {}
        Some(Value::Array(list)) => {
            for (i, raw) in list.iter().enumerate() {
                let label = raw["id"].as_str().unwrap_or("?");
                match parse_peer(raw) {
                    Ok(peer) => {
                        if peers.insert(peer.id.clone(), peer).is_some() {
                            out.push(format!("a2a.peers[{i}] ({label}): id is used twice"));
                        }
                    }
                    Err(why) => out.push(format!("a2a.peers[{i}] ({label}): {why}")),
                }
            }
        }
        Some(_) => out.push("a2a.peers must be a list".into()),
    }
    for workflow in document["workflows"].as_array().into_iter().flatten() {
        let flow = workflow["id"].as_str().unwrap_or("?");
        for step in workflow["steps"].as_array().into_iter().flatten() {
            if step["kind"].as_str() != Some("delegate") {
                continue;
            }
            let at = format!(
                "workflow {flow} step {}",
                step["id"].as_str().unwrap_or("?")
            );
            let peer_id = step["peer_id"].as_str().unwrap_or_default();
            match peers.get(peer_id) {
                None => out.push(format!("{at}: peer {peer_id:?} is not in a2a.peers")),
                Some(peer) => {
                    let skill = step["skill_id"].as_str().unwrap_or_default();
                    if !peer.skills.iter().any(|s| s == skill) {
                        out.push(format!(
                            "{at}: skill {skill:?} is not one peer {peer_id} lists"
                        ));
                    }
                }
            }
            let instructions = step["instructions"].as_str().unwrap_or_default();
            if instructions.trim().is_empty() || instructions.len() > MAX_INSTRUCTIONS {
                out.push(format!(
                    "{at}: instructions are required, at most {MAX_INSTRUCTIONS} bytes"
                ));
            }
            if step.get("send_input").is_some_and(|v| !v.is_boolean()) {
                out.push(format!("{at}: send_input is true or false"));
            }
            if let Some(t) = step.get("timeout_minutes")
                && !t
                    .as_i64()
                    .is_some_and(|m| (1..=MAX_TIMEOUT_MINUTES).contains(&m))
            {
                out.push(format!(
                    "{at}: timeout_minutes is 1 to {MAX_TIMEOUT_MINUTES}"
                ));
            }
        }
    }
    out
}

/// An IP range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, prefix) = text.split_once('/')?;
        let network: IpAddr = ip.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self { network, prefix })
    }

    const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Self {
        Self {
            network: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            prefix,
        }
    }

    const fn v6(network: Ipv6Addr, prefix: u8) -> Self {
        Self {
            network: IpAddr::V6(network),
            prefix,
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }

    /// Whether the whole range lies inside one private range.
    fn is_private_range(&self) -> bool {
        PRIVATE
            .iter()
            .any(|p| p.prefix <= self.prefix && p.contains(self.network))
    }
}

/// Ranges an administrator may open to an internal peer.
const PRIVATE: [Cidr; 5] = [
    Cidr::v4(10, 0, 0, 0, 8),
    Cidr::v4(172, 16, 0, 0, 12),
    Cidr::v4(192, 168, 0, 0, 16),
    Cidr::v4(100, 64, 0, 0, 10),
    Cidr::v6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// IPv4 addresses no peer may resolve to, beyond the standard library's
/// unspecified, loopback, link-local, multicast and broadcast.
const NEVER_V4: [Cidr; 7] = [
    Cidr::v4(0, 0, 0, 0, 8),
    Cidr::v4(192, 0, 0, 0, 24),
    Cidr::v4(192, 0, 2, 0, 24),
    Cidr::v4(198, 18, 0, 0, 15),
    Cidr::v4(198, 51, 100, 0, 24),
    Cidr::v4(203, 0, 113, 0, 24),
    Cidr::v4(240, 0, 0, 0, 4),
];

/// IPv6 addresses no peer may resolve to, beyond unspecified, loopback and
/// multicast.
const NEVER_V6: [Cidr; 8] = [
    // Link-local.
    Cidr::v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    // Documentation.
    Cidr::v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    // IETF protocol assignments (Teredo among them).
    Cidr::v6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    // NAT64, which embeds an IPv4 address of any kind.
    Cidr::v6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    Cidr::v6(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    // Discard-only.
    Cidr::v6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    // 6to4, which embeds an IPv4 address of any kind.
    Cidr::v6(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    // AWS's IPv6 instance metadata endpoint, inside a private range.
    Cidr::v6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254), 128),
];

/// Addresses no peer may resolve to, whatever an administrator allowed.
fn never(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || NEVER_V4.iter().any(|c| c.contains(ip))
        }
        IpAddr::V6(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || NEVER_V6.iter().any(|c| c.contains(ip))
        }
    }
}

/// Whether `peer` may be reached at `ip`: never a forbidden address; a
/// private one only inside the ranges the administrator opened for it.
pub fn permitted(peer: &Peer, ip: IpAddr) -> Result<(), String> {
    // An IPv4 address written as IPv6 is judged as itself.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    if never(ip) {
        return Err(format!("{} resolves to a forbidden address", peer.host));
    }
    if PRIVATE.iter().any(|p| p.contains(ip)) && !peer.allowed.iter().any(|c| c.contains(ip)) {
        return Err(format!(
            "{} resolves to a private address its registration does not allow",
            peer.host
        ));
    }
    Ok(())
}

/// Why a call to a peer did not give an answer.
#[derive(Debug, Clone, PartialEq)]
pub enum CallError {
    /// Worth trying again later: the network, a timeout, the peer's 5xx or
    /// 429.
    Retry(String),
    /// Not worth trying again: a forbidden address, a missing secret, the
    /// peer refused the request.
    Fail(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retry(why) | Self::Fail(why) => f.write_str(why),
        }
    }
}

/// Reaches peers. The real one is [`Https`]; tests script their own.
#[async_trait]
pub trait Peers: Send + Sync {
    /// `POST {peer.url}{path}` with `body`, or `GET` without one; the JSON
    /// object it answers.
    async fn call(&self, peer: &Peer, path: &str, body: Option<Value>) -> Result<Value, CallError>;
}

/// Peers over HTTPS, each call to addresses checked just before it.
pub struct Https {
    secrets_dir: PathBuf,
}

impl Https {
    pub fn new(secrets_dir: PathBuf) -> Self {
        Self { secrets_dir }
    }

    /// Every address `peer.host` resolves to now, if all are permitted.
    async fn addresses(&self, peer: &Peer) -> Result<Vec<SocketAddr>, CallError> {
        let found: Vec<SocketAddr> = tokio::net::lookup_host((peer.host.as_str(), peer.port))
            .await
            .map_err(|_| CallError::Retry(format!("{} does not resolve", peer.host)))?
            .collect();
        if found.is_empty() {
            return Err(CallError::Retry(format!("{} does not resolve", peer.host)));
        }
        for addr in &found {
            permitted(peer, addr.ip()).map_err(CallError::Fail)?;
        }
        Ok(found)
    }
}

#[async_trait]
impl Peers for Https {
    async fn call(&self, peer: &Peer, path: &str, body: Option<Value>) -> Result<Value, CallError> {
        if !crate::notify::safe_secret_name(&peer.secret) {
            return Err(CallError::Fail(format!(
                "peer {}: invalid secret name",
                peer.id
            )));
        }
        let token = tokio::fs::read_to_string(self.secrets_dir.join(&peer.secret))
            .await
            .map_err(|_| {
                CallError::Fail(format!(
                    "peer {}: its secret {:?} cannot be read",
                    peer.id, peer.secret
                ))
            })?;
        let addresses = self.addresses(peer).await?;
        // A client of its own, pinned to the addresses just checked: no
        // pool, proxy or redirect can take the call anywhere else, and TLS
        // still checks the certificate against the registered host.
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .pool_max_idle_per_host(0)
            .resolve_to_addrs(&peer.host, &addresses)
            .build()
            .map_err(|_| CallError::Fail(format!("peer {}: no HTTPS client", peer.id)))?;
        let url = format!("{}{path}", peer.url);
        let request = match &body {
            Some(body) => client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, MEDIA_TYPE)
                .body(body.to_string()),
            None => client.get(&url),
        }
        .header("A2A-Version", VERSION)
        .header(reqwest::header::ACCEPT, MEDIA_TYPE)
        .bearer_auth(token.trim());
        let failed = |e: reqwest::Error| {
            let kind = if e.is_timeout() {
                "timed out"
            } else if e.is_connect() {
                "connection failed"
            } else {
                "request failed"
            };
            CallError::Retry(format!("peer {}: {kind}", peer.id))
        };
        let mut response = request.send().await.map_err(failed)?;
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if bytes.len() + chunk.len() > MAX_RESPONSE {
                return Err(CallError::Fail(format!(
                    "peer {} answered more than {MAX_RESPONSE} bytes",
                    peer.id
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status.is_success() {
            return if answer.is_object() {
                Ok(answer)
            } else {
                Err(CallError::Fail(format!(
                    "peer {} answered no JSON object",
                    peer.id
                )))
            };
        }
        let reason = answer["error"]["details"][0]["reason"]
            .as_str()
            .or_else(|| answer["error"]["status"].as_str())
            .unwrap_or_default();
        let why = format!(
            "peer {} answered {} {}",
            peer.id,
            status.as_u16(),
            clip(reason, 80)
        );
        if status.is_server_error() || status.as_u16() == 429 {
            Err(CallError::Retry(why))
        } else {
            Err(CallError::Fail(why))
        }
    }
}

/// At most `max` bytes of `text`, on a character boundary.
pub fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// An id a peer gave that may go back into a URL path.
pub fn safe_remote_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn raw(url: &str) -> Value {
        json!({"id": "vendor", "url": url, "skills": ["triage"], "secret": "vendor-token"})
    }

    #[test]
    fn peers_are_https_hostnames_on_443_unless_a_port_is_declared() {
        let p = parse_peer(&raw("https://Agents.Example.org/a2a/")).unwrap();
        assert_eq!(p.url, "https://agents.example.org/a2a");
        assert_eq!((p.host.as_str(), p.port), ("agents.example.org", 443));
        for (url, why) in [
            ("http://agents.example.org", "https"),
            ("https://10.0.0.5/a2a", "not an IP"),
            ("https://[::1]/a2a", "not an IP"),
            ("https://u:p@agents.example.org", "credentials"),
            ("https://agents.example.org/a2a?x=1", "query"),
            ("https://agents.example.org:8443/a2a", "port"),
        ] {
            let err = parse_peer(&raw(url)).unwrap_err();
            assert!(err.contains(why), "{url}: {err}");
        }
        let mut declared = raw("https://agents.example.org:8443/a2a");
        declared["port"] = json!(8443);
        assert_eq!(
            parse_peer(&declared).unwrap().url,
            "https://agents.example.org:8443/a2a"
        );
        let mut bad = raw("https://agents.example.org");
        bad["secret"] = json!("../etc/passwd");
        assert!(parse_peer(&bad).is_err());
    }

    #[test]
    fn internal_peers_open_only_narrow_private_ranges() {
        let mut internal = raw("https://agents.corp.example");
        internal["allowed_cidrs"] = json!(["10.20.0.0/16"]);
        let peer = parse_peer(&internal).unwrap();
        assert!(permitted(&peer, "10.20.3.4".parse().unwrap()).is_ok());
        assert!(permitted(&peer, "10.21.0.1".parse().unwrap()).is_err());
        assert!(permitted(&peer, "::ffff:10.20.3.4".parse().unwrap()).is_ok());
        for cidr in [
            "127.0.0.0/8",
            "169.254.0.0/16",
            "0.0.0.0/0",
            "10.0.0.0/7",
            "fe80::/10",
            "8.8.8.0/24",
        ] {
            internal["allowed_cidrs"] = json!([cidr]);
            assert!(parse_peer(&internal).is_err(), "{cidr}");
        }
    }

    #[test]
    fn public_peers_reach_only_globally_routable_addresses() {
        let peer = parse_peer(&raw("https://agents.example.org")).unwrap();
        assert!(permitted(&peer, "93.184.215.14".parse().unwrap()).is_ok());
        assert!(permitted(&peer, "2606:2800:21f:cb07::1".parse().unwrap()).is_ok());
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2001:db8::1",
        ] {
            assert!(permitted(&peer, ip.parse().unwrap()).is_err(), "{ip}");
        }
    }

    #[test]
    fn delegate_steps_name_a_declared_peer_and_one_of_its_skills() {
        let document = json!({
            "a2a": {"peers": [raw("https://agents.example.org")]},
            "workflows": [{"id": "w", "steps": [
                {"id": "ok", "kind": "delegate", "peer_id": "vendor", "skill_id": "triage", "instructions": "Classify."},
                {"id": "ghost", "kind": "delegate", "peer_id": "nobody", "skill_id": "triage", "instructions": "x"},
                {"id": "skill", "kind": "delegate", "peer_id": "vendor", "skill_id": "deploy", "instructions": "x"},
                {"id": "empty", "kind": "delegate", "peer_id": "vendor", "skill_id": "triage", "instructions": " "},
                {"id": "slow", "kind": "delegate", "peer_id": "vendor", "skill_id": "triage", "instructions": "x", "timeout_minutes": 5000}
            ]}]
        });
        let found = problems(&document);
        assert_eq!(found.len(), 4, "{found:?}");
        for step in ["ghost", "skill", "empty", "slow"] {
            assert!(
                found.iter().any(|p| p.contains(&format!("step {step}"))),
                "{step}: {found:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_transport_refuses_a_peer_that_resolves_somewhere_forbidden() {
        let dir = std::env::temp_dir();
        let secret = format!("a2a-test-{}", std::process::id());
        std::fs::write(dir.join(&secret), "token").unwrap();
        let mut declared = raw("https://localhost/a2a");
        declared["secret"] = json!(secret);
        let peer = parse_peer(&declared).unwrap();
        let err = Https::new(dir.clone())
            .call(&peer, "/message:send", Some(json!({})))
            .await
            .unwrap_err();
        let _ = std::fs::remove_file(dir.join(&secret));
        assert!(
            matches!(&err, CallError::Fail(why) if why.contains("forbidden")),
            "{err:?}"
        );
    }
}
