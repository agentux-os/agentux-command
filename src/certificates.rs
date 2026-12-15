//! Each node's current certificate (agentux ADR 0031): which certificate a
//! node may connect with, and what `node.certificate.renew` answers
//! (agentux-protocol ADR 0023). Pure decisions over a [`Record`]; the
//! server keeps the record with the node's enrollment and holds a lock
//! around each decision.

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

/// How long the previous certificate stays usable after a renewal, unless
/// the node connects with the new one first.
pub const PREVIOUS_GRACE: TimeDelta = TimeDelta::hours(1);

/// A certificate as Command records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Held {
    /// Lowercase hex.
    pub serial: String,
    /// The certificate's notBefore: compared to tell which of two
    /// certificates for a node is newer, also across a restore.
    pub issued_at: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// The renewal waiting for the node to connect with its new certificate:
/// the request it answered and the certificate, to answer a retry with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    /// SHA-256 of the request's DER, lowercase hex.
    pub request_sha256: String,
    /// The certificate, DER base64url without padding.
    pub certificate: String,
    pub not_after: DateTime<Utc>,
}

/// A node's certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Held>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Held>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    /// Set by an enrollment without a certificate: until the node gets one,
    /// any certificate issued before it is refused (the node id's previous
    /// holder's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse_before: Option<DateTime<Utc>>,
}

/// What a presented certificate is to its node's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The node's current certificate.
    Current,
    /// Newer than the recorded one: issued after a backup that was restored
    /// since. It becomes the current one.
    Newer,
    /// The previous one, within [`PREVIOUS_GRACE`] of the renewal.
    Previous,
    /// The previous one, after that: good only for renewing with the
    /// pending request.
    RenewOnly,
    /// Anything else: an older certificate, or one replaced long ago.
    Refused,
}

/// How a node authenticated a renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// With a certificate, of this standing.
    Certificate(Standing),
    /// With its bearer credential (the migration, agentux ADR 0031).
    Bearer,
}

/// Why a renewal is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A request other than the pending one, with the previous certificate:
    /// recorded in the audit trail.
    NotThePendingRequest,
    /// A certificate that may not renew.
    NotAllowed,
}

impl Record {
    /// A new enrollment: `issued` is the node's only certificate, and any
    /// other is refused at once.
    pub fn enrolled(issued: Held) -> Self {
        Self {
            current: Some(issued),
            ..Self::default()
        }
    }

    /// A new enrollment without a certificate at `now`: every certificate
    /// issued before is refused.
    pub fn enrolled_without_certificate(now: DateTime<Utc>) -> Self {
        Self {
            refuse_before: Some(now),
            ..Self::default()
        }
    }

    /// What the certificate `serial`, issued at `issued_at`, is at `now`.
    pub fn standing(&self, serial: &str, issued_at: DateTime<Utc>, now: DateTime<Utc>) -> Standing {
        let Some(current) = &self.current else {
            // No certificate recorded (restored from before the node had
            // one): the handshake proved Command's CA issued it for this
            // node, unless it is older than the node's enrollment.
            return match self.refuse_before {
                Some(floor) if issued_at <= floor => Standing::Refused,
                _ => Standing::Newer,
            };
        };
        if current.serial == serial {
            return Standing::Current;
        }
        if let Some(previous) = &self.previous
            && previous.serial == serial
        {
            return if self.previous_until.is_some_and(|until| now < until) {
                Standing::Previous
            } else {
                Standing::RenewOnly
            };
        }
        if issued_at > current.issued_at {
            Standing::Newer
        } else {
            Standing::Refused
        }
    }

    /// The record once the node connected with a certificate of `standing`
    /// (`held`): the new certificate ends the renewal, a newer one replaces
    /// the record. `None` when nothing changes.
    pub fn connected(&self, standing: Standing, held: &Held) -> Option<Self> {
        match standing {
            Standing::Current if self.previous.is_some() || self.pending.is_some() => {
                Some(Self::enrolled(held.clone()))
            }
            Standing::Newer => Some(Self::enrolled(held.clone())),
            _ => None,
        }
    }

    /// Answers a renewal of `request_sha256` proved by `proof`: the pending
    /// certificate again for the pending request, or `Ok(None)` when a new
    /// one is to be issued (then [`Self::renewed`]).
    pub fn renewal(&self, proof: Proof, request_sha256: &str) -> Result<Option<&Pending>, Refusal> {
        if let Some(pending) = &self.pending
            && pending.request_sha256 == request_sha256
            && proof != Proof::Certificate(Standing::Refused)
        {
            return Ok(Some(pending));
        }
        match proof {
            Proof::Bearer
            | Proof::Certificate(Standing::Current)
            | Proof::Certificate(Standing::Newer) => Ok(None),
            Proof::Certificate(Standing::Previous | Standing::RenewOnly) => {
                Err(Refusal::NotThePendingRequest)
            }
            Proof::Certificate(Standing::Refused) => Err(Refusal::NotAllowed),
        }
    }

    /// The record after issuing `issued` for a renewal at `now`, proved by
    /// a certificate `presented` (or `None`, the bearer credential).
    pub fn renewed(
        &self,
        presented: Option<&Held>,
        issued: Held,
        pending: Pending,
        now: DateTime<Utc>,
    ) -> Self {
        let previous = presented.cloned().or_else(|| self.current.clone());
        Self {
            current: Some(issued),
            previous_until: previous.as_ref().map(|_| now + PREVIOUS_GRACE),
            previous,
            pending: Some(pending),
            refuse_before: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minutes: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() + TimeDelta::minutes(minutes)
    }

    fn held(serial: &str, issued: i64) -> Held {
        Held {
            serial: serial.into(),
            issued_at: at(issued),
            not_after: at(issued) + TimeDelta::days(30),
        }
    }

    fn pending(request: &str) -> Pending {
        Pending {
            request_sha256: request.into(),
            certificate: format!("cert-for-{request}"),
            not_after: at(0) + TimeDelta::days(30),
        }
    }

    #[test]
    fn only_the_current_certificate_and_a_newer_one_connect() {
        let record = Record::enrolled(held("aa", 0));
        assert_eq!(record.standing("aa", at(0), at(5)), Standing::Current);
        assert_eq!(
            record.standing("bb", at(-10), at(5)),
            Standing::Refused,
            "older"
        );
        assert_eq!(
            record.standing("cc", at(0), at(5)),
            Standing::Refused,
            "not newer"
        );
        // Issued after a backup that was restored since: it wins.
        assert_eq!(record.standing("dd", at(1), at(5)), Standing::Newer);
        let replaced = record.connected(Standing::Newer, &held("dd", 1)).unwrap();
        assert_eq!(replaced.standing("aa", at(0), at(6)), Standing::Refused);
        assert_eq!(
            Record::default().standing("aa", at(0), at(0)),
            Standing::Newer
        );
        // Enrolled again without a certificate: the old holder's is refused.
        let again = Record::enrolled_without_certificate(at(10));
        assert_eq!(again.standing("aa", at(0), at(11)), Standing::Refused);
        assert_eq!(again.standing("ee", at(12), at(13)), Standing::Newer);
    }

    #[test]
    fn a_renewal_keeps_the_previous_certificate_for_an_hour_then_for_the_pending_request_only() {
        let record = Record::enrolled(held("aa", 0));
        assert_eq!(
            record.renewal(Proof::Certificate(Standing::Current), "r1"),
            Ok(None)
        );
        let renewed = record.renewed(
            Some(&held("aa", 0)),
            held("bb", 100),
            pending("r1"),
            at(100),
        );

        assert_eq!(renewed.standing("bb", at(100), at(101)), Standing::Current);
        assert_eq!(renewed.standing("aa", at(0), at(159)), Standing::Previous);
        assert_eq!(renewed.standing("aa", at(0), at(160)), Standing::RenewOnly);
        // A retry gets the same certificate, whichever it presents.
        for standing in [Standing::Current, Standing::Previous, Standing::RenewOnly] {
            assert_eq!(
                renewed.renewal(Proof::Certificate(standing), "r1"),
                Ok(Some(&pending("r1")))
            );
        }
        assert_eq!(
            renewed.renewal(Proof::Bearer, "r1"),
            Ok(Some(&pending("r1")))
        );
        // Another request with the previous certificate is a stolen key's.
        for standing in [Standing::Previous, Standing::RenewOnly] {
            assert_eq!(
                renewed.renewal(Proof::Certificate(standing), "r2"),
                Err(Refusal::NotThePendingRequest)
            );
        }
        assert_eq!(
            renewed.renewal(Proof::Certificate(Standing::Refused), "r1"),
            Err(Refusal::NotAllowed)
        );

        // Connecting with the new certificate ends the renewal.
        let done = renewed
            .connected(Standing::Current, &held("bb", 100))
            .unwrap();
        assert_eq!(done, Record::enrolled(held("bb", 100)));
        assert_eq!(done.standing("aa", at(0), at(101)), Standing::Refused);
        assert_eq!(done.connected(Standing::Current, &held("bb", 100)), None);
    }

    #[test]
    fn a_node_moving_from_its_bearer_credential_gets_its_first_certificate() {
        let record = Record::default();
        assert_eq!(record.renewal(Proof::Bearer, "r1"), Ok(None));
        let first = record.renewed(None, held("aa", 0), pending("r1"), at(0));
        assert_eq!(first.previous, None);
        assert_eq!(first.previous_until, None);
        assert_eq!(first.renewal(Proof::Bearer, "r1"), Ok(Some(&pending("r1"))));
        assert_eq!(first.standing("aa", at(0), at(1)), Standing::Current);
    }
}
