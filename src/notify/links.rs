//! Approval action links: a random token per decision (approve, reject)
//! and channel, of which Command keeps only the SHA-256. A link expires,
//! works once, and spends its sibling with it: once someone decides
//! through a message, its other link is used too. A link never decides by
//! itself: the operator who opens it signs in, and their capability in the
//! approval's organization is checked, as in Office.

use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use deadpool_postgres::GenericClient;
use sha2::{Digest, Sha256};

/// How long a link works.
pub const LIFETIME_HOURS: i64 = 24;
/// Every token starts with this.
pub const PREFIX: &str = "axl_";

/// A new token and the hash Command keeps of it.
#[derive(Debug, Clone)]
pub struct Minted {
    pub token: String,
    pub hash: String,
}

pub fn mint() -> Minted {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the system's random source");
    let token = format!(
        "{PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    );
    Minted {
        hash: hash(&token),
        token,
    }
}

pub fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Whether `token` has a token's shape, before any lookup.
pub fn well_formed(token: &str) -> bool {
    token.len() == PREFIX.len() + 43
        && token.starts_with(PREFIX)
        && token[PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// What a link decides.
#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub organization_id: String,
    pub approval_id: String,
    pub decision: String,
    pub channel_id: String,
    pub channel_kind: String,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// No such link: forged, mistyped or never issued.
    Unknown,
    Expired,
    Used,
}

impl Refusal {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Unknown => "This link is not valid.",
            Self::Expired => "This link has expired. Decide in Office instead.",
            Self::Used => "This link was already used: the approval has been decided.",
        }
    }
}

/// Records a minted link.
#[allow(clippy::too_many_arguments)]
pub async fn store(
    client: &impl GenericClient,
    minted: &Minted,
    organization_id: &str,
    approval_id: &str,
    decision: &str,
    channel_id: &str,
    channel_kind: &str,
    delivery_id: &str,
    now: DateTime<Utc>,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "INSERT INTO approval_action_links (token_sha256,organization_id,approval_id,decision,channel_id,channel_kind,delivery_id,expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            &[
                &minted.hash,
                &organization_id,
                &approval_id,
                &decision,
                &channel_id,
                &channel_kind,
                &delivery_id,
                &(now + Duration::hours(LIFETIME_HOURS)),
            ],
        )
        .await
        .map(|_| ())
}

fn link(row: &tokio_postgres::Row) -> Link {
    Link {
        organization_id: row.get(0),
        approval_id: row.get(1),
        decision: row.get(2),
        channel_id: row.get(3),
        channel_kind: row.get(4),
        expires_at: row.get(5),
        used: row.get::<_, Option<DateTime<Utc>>>(6).is_some(),
    }
}

const COLUMNS: &str =
    "organization_id,approval_id,decision,channel_id,channel_kind,expires_at,used_at";

/// The link `token` names, if it can still be used.
pub async fn find(
    client: &impl GenericClient,
    token: &str,
    now: DateTime<Utc>,
) -> Result<Result<Link, Refusal>, tokio_postgres::Error> {
    if !well_formed(token) {
        return Ok(Err(Refusal::Unknown));
    }
    let row = client
        .query_opt(
            &format!("SELECT {COLUMNS} FROM approval_action_links WHERE token_sha256=$1"),
            &[&hash(token)],
        )
        .await?;
    Ok(match row.as_ref().map(link) {
        None => Err(Refusal::Unknown),
        Some(link) if link.used => Err(Refusal::Used),
        Some(link) if link.expires_at <= now => Err(Refusal::Expired),
        Some(link) => Ok(link),
    })
}

/// Spends the link `token` (and its sibling) for `operator`, once.
pub async fn consume(
    client: &mut deadpool_postgres::Client,
    token: &str,
    operator: &str,
    now: DateTime<Utc>,
) -> Result<Result<Link, Refusal>, tokio_postgres::Error> {
    if !well_formed(token) {
        return Ok(Err(Refusal::Unknown));
    }
    let tx = client.transaction().await?;
    let row = tx
        .query_opt(
            &format!(
                "UPDATE approval_action_links SET used_at=$3, used_by=$2
                 WHERE token_sha256=$1 AND used_at IS NULL AND expires_at > $3
                 RETURNING {COLUMNS}"
            ),
            &[&hash(token), &operator, &now],
        )
        .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        // Why not: the same reasons `find` gives.
        return Ok(match find(&*client, token, now).await? {
            Ok(_) => Err(Refusal::Used),
            Err(refusal) => Err(refusal),
        });
    };
    let spent = link(&row);
    tx.execute(
        "UPDATE approval_action_links SET used_at=$3, used_by='(sibling decided)'
         WHERE organization_id=$1 AND approval_id=$2 AND used_at IS NULL",
        &[&spent.organization_id, &spent.approval_id, &now],
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(Link {
        used: true,
        ..spent
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_and_only_their_hash_is_kept() {
        let a = mint();
        let b = mint();
        assert_ne!(a.token, b.token);
        assert!(well_formed(&a.token), "{}", a.token);
        assert_eq!(a.hash, hash(&a.token));
        assert_ne!(a.hash, a.token);
        assert!(!well_formed("axl_short"));
        assert!(!well_formed(&a.token.replace("axl_", "xyz_")));
        assert!(!well_formed(&format!("{}'", &a.token[..a.token.len() - 1])));
    }
}
