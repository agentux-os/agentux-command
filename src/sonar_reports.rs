//! Sonar security & PQC readiness report storage and commercial entitlement unlock.
//!
//! Each run's audit findings and CycloneDX CBOM can be published once, previewed
//! as a redacted Executive Snapshot (`mode=teaser`), and unlocked (`POST /unlock`)
//! before `mode=full` reveals exact targets, remediation guidance, and CBOM.
//!
//! An unlock belongs to the content it was granted for: publishing different
//! findings or CBOM to the same run locks the report again.
//!
//! An unlock needs an unlock token: a JWT signed with Ed25519 (`EdDSA`) by the
//! billing system once the report is paid for, verified against the public
//! keys Command is configured with ([`UnlockKeys`]). Its claims name what was
//! paid for: `org`, `run`, `digest` (the report's `digestSha256`) and `ref`
//! (the payment, kept as the `unlockRef`), with `aud` [`UNLOCK_AUDIENCE`] and
//! `exp`. Without keys, nothing can be unlocked.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::now_rfc3339;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishReportInput {
    #[serde(default, alias = "scanned_files")]
    pub scanned_files: usize,
    #[serde(default, alias = "generated_at")]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub findings: Vec<Value>,
    #[serde(default)]
    pub cbom: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SonarReportRecord {
    pub organization_id: String,
    pub run_id: String,
    pub scanned_files: usize,
    pub generated_at: String,
    pub findings: Vec<Value>,
    pub cbom: Option<Value>,
    pub posture_score: u8,
    pub pqc_readiness_score: u8,
    pub hndl_p0: usize,
    pub digest_sha256: String,
    pub unlocked: bool,
    pub unlock_ref: Option<String>,
    pub unlocked_at: Option<String>,
}

/// Computes `(posture_score, pqc_readiness_score, hndl_p0)` matching `packages/sonar-audit/report.mjs`.
pub fn compute_scores(findings: &[Value]) -> (u8, u8, usize) {
    let mut posture_penalty: u32 = 0;
    let mut pqc_penalty: u32 = 0;
    let mut hndl_p0: usize = 0;

    for f in findings {
        let sev = f.get("severity").and_then(Value::as_str).unwrap_or("info");
        posture_penalty += match sev {
            "critical" => 18,
            "high" => 10,
            "medium" => 4,
            "low" => 1,
            _ => 0,
        };
        if let Some(risk) = f
            .get("pqc")
            .and_then(|p| p.get("hndlRisk"))
            .and_then(Value::as_str)
        {
            if risk == "p0" {
                hndl_p0 += 1;
            }
            pqc_penalty += match risk {
                "p0" => 15,
                "p1" => 7,
                "p2" => 3,
                _ => 0,
            };
        }
    }

    let posture = 100u32.saturating_sub(posture_penalty) as u8;
    let pqc = 100u32.saturating_sub(pqc_penalty) as u8;
    (posture, pqc, hndl_p0)
}

/// What an unlock is granted for: the findings and the CBOM.
fn sha256_content(findings: &[Value], cbom: Option<&Value>) -> String {
    let bytes =
        serde_json::to_vec(&json!({"findings": findings, "cbom": cbom})).unwrap_or_default();
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

impl SonarReportRecord {
    pub fn from_input(org: &str, run: &str, input: PublishReportInput) -> Self {
        let (posture_score, pqc_readiness_score, hndl_p0) = compute_scores(&input.findings);
        let digest_sha256 = sha256_content(&input.findings, input.cbom.as_ref());
        Self {
            organization_id: org.to_string(),
            run_id: run.to_string(),
            scanned_files: input.scanned_files,
            generated_at: input.generated_at.unwrap_or_else(now_rfc3339),
            findings: input.findings,
            cbom: input.cbom,
            posture_score,
            pqc_readiness_score,
            hndl_p0,
            digest_sha256,
            unlocked: false,
            unlock_ref: None,
            unlocked_at: None,
        }
    }

    /// Redacted Executive Snapshot: exposes scores and high-level finding metadata only.
    pub fn teaser_view(&self) -> Value {
        let redacted: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                json!({
                    "findingId": f.get("findingId").cloned().unwrap_or(Value::Null),
                    "severity": f.get("severity").cloned().unwrap_or(Value::Null),
                    "sector": f.get("sector").cloned().unwrap_or(Value::Null),
                    "title": f.get("title").cloned().unwrap_or(Value::Null),
                    "category": f.get("category").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        json!({
            "mode": "teaser",
            "organizationId": self.organization_id,
            "runId": self.run_id,
            "scannedFiles": self.scanned_files,
            "generatedAt": self.generated_at,
            "postureScore": self.posture_score,
            "pqcReadinessScore": self.pqc_readiness_score,
            "hndlP0": self.hndl_p0,
            "findingsCount": self.findings.len(),
            "unlocked": self.unlocked,
            "digestSha256": self.digest_sha256,
            "findings": redacted,
        })
    }

    /// Full unlocked report with exact targets, remediation guidance, PQC metadata, and CBOM.
    pub fn full_view(&self) -> Value {
        json!({
            "mode": "full",
            "organizationId": self.organization_id,
            "runId": self.run_id,
            "scannedFiles": self.scanned_files,
            "generatedAt": self.generated_at,
            "postureScore": self.posture_score,
            "pqcReadinessScore": self.pqc_readiness_score,
            "hndlP0": self.hndl_p0,
            "findingsCount": self.findings.len(),
            "unlocked": self.unlocked,
            "unlockRef": self.unlock_ref,
            "unlockedAt": self.unlocked_at,
            "digestSha256": self.digest_sha256,
            "findings": self.findings,
            "cbom": self.cbom,
        })
    }
}

/// AgentUX billing's public keys, which every Command trusts unless it is
/// configured otherwise: a paid report unlocks wherever Command runs, with
/// nothing to set up. A new key ships in a release; the old one stays
/// listed until every token signed with it has expired.
pub const AGENTUX_BILLING_KEYS: &[&str] = &["E23fwNgtLjHVBYScM6zIK5uKWG282ubPqEA0s8waZzM"];

/// The audience an unlock token is issued for.
pub const UNLOCK_AUDIENCE: &str = "agentux-command:sonar-unlock";

/// How long an unlock token may say it is valid, at most.
const UNLOCK_TOKEN_MAX_LIFETIME_SECONDS: i64 = 24 * 60 * 60;

/// The public keys unlock tokens are verified against: more than one while
/// the billing system's key is rotated.
#[derive(Clone)]
pub struct UnlockKeys(Vec<DecodingKey>);

impl std::fmt::Debug for UnlockKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UnlockKeys({})", self.0.len())
    }
}

/// Why an unlock token was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Not a token signed by a configured key, for this audience, unexpired.
    Invalid(String),
    /// Signed, but for another organization, run or content.
    NotForThisReport(&'static str),
}

#[derive(Deserialize)]
struct UnlockClaims {
    org: String,
    run: String,
    digest: String,
    #[serde(rename = "ref")]
    reference: String,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
}

impl UnlockKeys {
    /// Ed25519 public keys, comma-separated, each as the base64url `x` of its
    /// JWK (the 32 raw key bytes).
    pub fn parse(list: &str) -> Result<Self, String> {
        let mut keys = Vec::new();
        for x in list.split(',').map(str::trim).filter(|x| !x.is_empty()) {
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(x.trim_end_matches('='))
                .map_err(|_| format!("sonar unlock key is not base64url: {x}"))?;
            if raw.len() != 32 {
                return Err(format!(
                    "sonar unlock key is not an Ed25519 public key: {x}"
                ));
            }
            keys.push(DecodingKey::from_ed_der(&raw));
        }
        if keys.is_empty() {
            return Err("no sonar unlock key given".into());
        }
        Ok(Self(keys))
    }

    /// [`AGENTUX_BILLING_KEYS`].
    pub fn agentux_billing() -> Self {
        Self::parse(&AGENTUX_BILLING_KEYS.join(","))
            .expect("AGENTUX_BILLING_KEYS are Ed25519 public keys")
    }

    /// What `AGENTUX_COMMAND_SONAR_UNLOCK_KEYS` says: unset, AgentUX
    /// billing's keys; `off`, none; otherwise the keys it lists, in their
    /// place.
    pub fn from_setting(setting: &str) -> Result<Option<Self>, String> {
        match setting.trim() {
            "" => Ok(Some(Self::agentux_billing())),
            "off" => Ok(None),
            keys => Self::parse(keys).map(Some),
        }
    }

    /// The payment reference of a token that unlocks `org`'s report for
    /// `run` with this `digest`.
    pub fn verify(
        &self,
        token: &str,
        org: &str,
        run: &str,
        digest: &str,
    ) -> Result<String, TokenError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_audience(&[UNLOCK_AUDIENCE]);
        validation.set_required_spec_claims(&["exp", "aud"]);
        validation.leeway = 60;
        let mut last = String::from("no key");
        let mut claims = None;
        for key in &self.0 {
            match jsonwebtoken::decode::<UnlockClaims>(token, key, &validation) {
                Ok(data) => {
                    claims = Some(data.claims);
                    break;
                }
                Err(e) => last = e.to_string(),
            }
        }
        let claims = claims.ok_or(TokenError::Invalid(last))?;
        let now = chrono::Utc::now().timestamp();
        let issued = claims.iat.unwrap_or(now);
        if claims.exp - issued.min(now) > UNLOCK_TOKEN_MAX_LIFETIME_SECONDS {
            return Err(TokenError::Invalid("valid for more than a day".into()));
        }
        if claims.org != org {
            return Err(TokenError::NotForThisReport("organization"));
        }
        if claims.run != run {
            return Err(TokenError::NotForThisReport("run"));
        }
        if claims.digest != digest {
            return Err(TokenError::NotForThisReport("content"));
        }
        let reference = claims.reference.trim();
        if reference.is_empty() || reference.len() > 256 {
            return Err(TokenError::Invalid(
                "ref is required, at most 256 bytes".into(),
            ));
        }
        Ok(reference.to_string())
    }
}

/// An unlock token for `org`'s report on `run` with content `digest`, paid
/// with `reference`, valid for `minutes` (at most a day), signed with the
/// billing system's Ed25519 private key (`pem`, PKCS#8 as `openssl genpkey
/// -algorithm ed25519` writes it). What `agentux-command sonar-unlock-token`
/// prints, and what a billing system issues the same way.
pub fn sign_unlock_token(
    pem: &str,
    org: &str,
    run: &str,
    digest: &str,
    reference: &str,
    minutes: i64,
) -> Result<String, String> {
    if !(1..=UNLOCK_TOKEN_MAX_LIFETIME_SECONDS / 60).contains(&minutes) {
        return Err("an unlock token is valid for 1 minute to a day".into());
    }
    if org.is_empty() || run.is_empty() {
        return Err("the organization and the run are required".into());
    }
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the digest is the report's digestSha256 (64 hex digits)".into());
    }
    let reference = reference.trim();
    if reference.is_empty() || reference.len() > 256 {
        return Err("the payment reference is required, at most 256 bytes".into());
    }
    let body: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "-----BEGIN PRIVATE KEY-----")
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()
        .filter(|der| !der.is_empty())
        .ok_or("the key is not a PEM private key (BEGIN PRIVATE KEY)")?;
    let now = chrono::Utc::now().timestamp();
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(Algorithm::EdDSA),
        &json!({
            "aud": UNLOCK_AUDIENCE,
            "org": org,
            "run": run,
            "digest": digest.to_ascii_lowercase(),
            "ref": reference,
            "iat": now,
            "exp": now + minutes * 60,
        }),
        &jsonwebtoken::EncodingKey::from_ed_der(&der),
    )
    .map_err(|e| format!("cannot sign with this key (an Ed25519 private key?): {e}"))
}

pub type StoreResult<T> = std::result::Result<T, String>;

/// Where reports and their unlocks are kept.
#[async_trait]
pub trait Store: Send + Sync {
    /// Keeps `record` for its run, replacing the one there. The unlock stays
    /// only if the content (its digest) is the same.
    async fn put(&self, record: SonarReportRecord) -> StoreResult<SonarReportRecord>;
    async fn get(&self, org: &str, run: &str) -> StoreResult<Option<SonarReportRecord>>;
    /// Unlocks the run's report if its content still has `digest`; the
    /// first unlock stays. `None` without such a report.
    async fn unlock(
        &self,
        org: &str,
        run: &str,
        digest: &str,
        unlock_ref: String,
    ) -> StoreResult<Option<SonarReportRecord>>;
}

/// Reports in memory: the demo server and tests.
#[derive(Default)]
pub struct Memory {
    records: Mutex<HashMap<(String, String), SonarReportRecord>>,
}

impl Memory {
    fn lock(&self) -> MutexGuard<'_, HashMap<(String, String), SonarReportRecord>> {
        self.records.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Store for Memory {
    async fn put(&self, mut record: SonarReportRecord) -> StoreResult<SonarReportRecord> {
        let mut guard = self.lock();
        let key = (record.organization_id.clone(), record.run_id.clone());
        if let Some(prev) = guard.get(&key)
            && prev.unlocked
            && prev.digest_sha256 == record.digest_sha256
        {
            record.unlocked = true;
            record.unlock_ref = prev.unlock_ref.clone();
            record.unlocked_at = prev.unlocked_at.clone();
        }
        guard.insert(key, record.clone());
        Ok(record)
    }

    async fn get(&self, org: &str, run: &str) -> StoreResult<Option<SonarReportRecord>> {
        Ok(self
            .lock()
            .get(&(org.to_string(), run.to_string()))
            .cloned())
    }

    async fn unlock(
        &self,
        org: &str,
        run: &str,
        digest: &str,
        unlock_ref: String,
    ) -> StoreResult<Option<SonarReportRecord>> {
        let mut guard = self.lock();
        let Some(rec) = guard
            .get_mut(&(org.to_string(), run.to_string()))
            .filter(|rec| rec.digest_sha256 == digest)
        else {
            return Ok(None);
        };
        if !rec.unlocked {
            rec.unlocked = true;
            rec.unlock_ref = Some(unlock_ref);
            rec.unlocked_at = Some(now_rfc3339());
        }
        Ok(Some(rec.clone()))
    }
}

/// Reports in PostgreSQL (migration 021).
pub struct Postgres {
    pool: deadpool_postgres::Pool,
}

impl Postgres {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self { pool }
    }
}

fn storage(e: impl std::fmt::Display) -> String {
    format!("sonar report storage: {e}")
}

const COLUMNS: &str = "organization_id, run_id, report, digest_sha256, unlock_ref, unlocked_at";

/// What was published, as stored. The scores are computed again on reading.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    scanned_files: usize,
    generated_at: String,
    findings: Vec<Value>,
    cbom: Option<Value>,
}

fn row_record(row: &tokio_postgres::Row) -> StoreResult<SonarReportRecord> {
    let report: Value = row.get(2);
    let stored: Stored = serde_json::from_value(report).map_err(storage)?;
    let (posture_score, pqc_readiness_score, hndl_p0) = compute_scores(&stored.findings);
    let unlock_ref: Option<String> = row.get(4);
    let unlocked_at: Option<chrono::DateTime<chrono::Utc>> = row.get(5);
    let unlocked_at = unlocked_at.map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true));
    Ok(SonarReportRecord {
        organization_id: row.get(0),
        run_id: row.get(1),
        scanned_files: stored.scanned_files,
        generated_at: stored.generated_at,
        findings: stored.findings,
        cbom: stored.cbom,
        posture_score,
        pqc_readiness_score,
        hndl_p0,
        digest_sha256: row.get(3),
        unlocked: unlock_ref.is_some(),
        unlock_ref,
        unlocked_at,
    })
}

#[async_trait]
impl Store for Postgres {
    async fn put(&self, record: SonarReportRecord) -> StoreResult<SonarReportRecord> {
        let report = serde_json::to_value(Stored {
            scanned_files: record.scanned_files,
            generated_at: record.generated_at.clone(),
            findings: record.findings.clone(),
            cbom: record.cbom.clone(),
        })
        .map_err(storage)?;
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_one(
                &format!(
                    "INSERT INTO sonar_reports (organization_id, run_id, report, digest_sha256, updated_at)
                     VALUES ($1, $2, $3, $4, now())
                     ON CONFLICT (organization_id, run_id) DO UPDATE SET
                         report = EXCLUDED.report,
                         digest_sha256 = EXCLUDED.digest_sha256,
                         updated_at = now(),
                         unlock_ref = CASE WHEN sonar_reports.digest_sha256 = EXCLUDED.digest_sha256
                             THEN sonar_reports.unlock_ref END,
                         unlocked_at = CASE WHEN sonar_reports.digest_sha256 = EXCLUDED.digest_sha256
                             THEN sonar_reports.unlocked_at END
                     RETURNING {COLUMNS}"
                ),
                &[
                    &record.organization_id,
                    &record.run_id,
                    &report,
                    &record.digest_sha256,
                ],
            )
            .await
            .map_err(storage)?;
        row_record(&row)
    }

    async fn get(&self, org: &str, run: &str) -> StoreResult<Option<SonarReportRecord>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!(
                    "SELECT {COLUMNS} FROM sonar_reports WHERE organization_id = $1 AND run_id = $2"
                ),
                &[&org, &run],
            )
            .await
            .map_err(storage)?;
        row.as_ref().map(row_record).transpose()
    }

    async fn unlock(
        &self,
        org: &str,
        run: &str,
        digest: &str,
        unlock_ref: String,
    ) -> StoreResult<Option<SonarReportRecord>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!(
                    "UPDATE sonar_reports SET
                         unlock_ref = COALESCE(unlock_ref, $3),
                         unlocked_at = COALESCE(unlocked_at, $4)
                     WHERE organization_id = $1 AND run_id = $2 AND digest_sha256 = $5
                     RETURNING {COLUMNS}"
                ),
                &[&org, &run, &unlock_ref, &chrono::Utc::now(), &digest],
            )
            .await
            .map_err(storage)?;
        row.as_ref().map(row_record).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> PublishReportInput {
        PublishReportInput {
            scanned_files: 42,
            generated_at: Some("2026-12-09T02:00:00Z".into()),
            findings: vec![
                json!({
                    "findingId": "f-1",
                    "severity": "critical",
                    "sector": "api",
                    "title": "JWT none",
                    "category": "Authentication",
                    "target": "src/auth.rs:10",
                    "remediationSummary": "Pin ES384"
                }),
                json!({
                    "findingId": "f-2",
                    "severity": "high",
                    "sector": "crypto-pqc",
                    "title": "RSA-2048",
                    "category": "Post-Quantum Cryptography",
                    "target": "nginx.conf:12",
                    "remediationSummary": "Use X25519MLKEM768",
                    "pqc": { "hndlRisk": "p0" }
                }),
            ],
            cbom: Some(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6" })),
        }
    }

    #[tokio::test]
    async fn scores_digest_teaser_redaction_and_unlock_transition() {
        let store = Memory::default();
        let rec = store
            .put(SonarReportRecord::from_input(
                "acme",
                "run-1",
                sample_input(),
            ))
            .await
            .unwrap();
        assert_eq!(rec.posture_score, 72);
        assert_eq!(rec.pqc_readiness_score, 85);
        assert_eq!(rec.hndl_p0, 1);
        assert_eq!(rec.digest_sha256.len(), 64);
        assert!(!rec.unlocked);

        let teaser = rec.teaser_view();
        assert_eq!(teaser["mode"], "teaser");
        assert!(teaser["findings"][0].get("target").is_none());
        assert!(teaser.get("cbom").is_none());

        let unlocked = store
            .unlock("acme", "run-1", &rec.digest_sha256, "stripe_pi_123".into())
            .await
            .unwrap()
            .unwrap();
        assert!(unlocked.unlocked);
        assert_eq!(unlocked.unlock_ref.as_deref(), Some("stripe_pi_123"));
        let full = unlocked.full_view();
        assert_eq!(full["mode"], "full");
        assert_eq!(full["findings"][0]["target"], "src/auth.rs:10");
        assert_eq!(full["cbom"]["bomFormat"], "CycloneDX");

        // The same content again keeps the unlock.
        let again = store
            .put(SonarReportRecord::from_input(
                "acme",
                "run-1",
                sample_input(),
            ))
            .await
            .unwrap();
        assert!(again.unlocked);
        assert_eq!(again.unlock_ref.as_deref(), Some("stripe_pi_123"));

        // Other findings, or another CBOM, lock it again.
        let mut other = sample_input();
        other.findings.pop();
        let relocked = store
            .put(SonarReportRecord::from_input("acme", "run-1", other))
            .await
            .unwrap();
        assert!(!relocked.unlocked);
        assert!(relocked.unlock_ref.is_none());
        // An unlock for the old content does not apply to the new one.
        assert!(
            store
                .unlock("acme", "run-1", &rec.digest_sha256, "stripe_pi_456".into())
                .await
                .unwrap()
                .is_none()
        );
        store
            .unlock(
                "acme",
                "run-1",
                &relocked.digest_sha256,
                "stripe_pi_456".into(),
            )
            .await
            .unwrap()
            .unwrap();
        let mut cbom = sample_input();
        cbom.findings.pop();
        cbom.cbom = Some(json!({ "bomFormat": "CycloneDX", "specVersion": "1.7" }));
        let relocked = store
            .put(SonarReportRecord::from_input("acme", "run-1", cbom))
            .await
            .unwrap();
        assert!(!relocked.unlocked);

        // No report, nothing to unlock.
        assert!(
            store
                .unlock("acme", "run-2", &rec.digest_sha256, "x".into())
                .await
                .unwrap()
                .is_none()
        );
    }

    // Test keys only: Ed25519 PKCS#8 private keys and their public `x`.
    const BILLING_KEY: &str = "MC4CAQAwBQYDK2VwBCIEICy2Y+dO/DWY/cO78Hm9L5pkbLoG+xvMMxRnFx26TKSC";
    const BILLING_X: &str = "FZxkw4j_2lIyxTtiZ_eyoGkAwnbQV4rF0Ad2hXqQ-Sg";
    const OTHER_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIGIL2cLC8PHAJXUMQayIC19tQj7SvsLVumrkoDPmKMqd";
    const OTHER_X: &str = "oRNtuCvxgT4B8h4iBRvkdwOca8AbzD6GZ1Pp7xMxc1c";

    fn token(key: &str, claims: Value) -> String {
        let der = base64::engine::general_purpose::STANDARD
            .decode(key)
            .unwrap();
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::EdDSA),
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(&der),
        )
        .unwrap()
    }

    fn claims(digest: &str) -> Value {
        let now = chrono::Utc::now().timestamp();
        json!({
            "aud": UNLOCK_AUDIENCE,
            "org": "acme",
            "run": "run-1",
            "digest": digest,
            "ref": "pay_1",
            "iat": now,
            "exp": now + 600,
        })
    }

    #[test]
    fn unlock_tokens_are_checked_for_signature_audience_expiry_and_report() {
        let digest = "d".repeat(64);
        let keys = UnlockKeys::parse(BILLING_X).unwrap();
        let verify = |t: &str| keys.verify(t, "acme", "run-1", &digest);

        assert_eq!(
            verify(&token(BILLING_KEY, claims(&digest))),
            Ok("pay_1".into())
        );

        // Another key, until it is configured too (rotation).
        let other = token(OTHER_KEY, claims(&digest));
        assert!(matches!(verify(&other), Err(TokenError::Invalid(_))));
        let rotating = UnlockKeys::parse(&format!("{BILLING_X},{OTHER_X}")).unwrap();
        assert_eq!(
            rotating.verify(&other, "acme", "run-1", &digest),
            Ok("pay_1".into())
        );

        let mutate = |f: &dyn Fn(&mut Value)| {
            let mut c = claims(&digest);
            f(&mut c);
            verify(&token(BILLING_KEY, c))
        };
        let now = chrono::Utc::now().timestamp();
        assert!(matches!(
            mutate(&|c| c["aud"] = json!("other")),
            Err(TokenError::Invalid(_))
        ));
        assert!(matches!(
            mutate(&|c| c
                .as_object_mut()
                .unwrap()
                .remove("aud")
                .map(|_| ())
                .unwrap()),
            Err(TokenError::Invalid(_))
        ));
        assert!(matches!(
            mutate(&|c| c["exp"] = json!(now - 3600)),
            Err(TokenError::Invalid(_))
        ));
        assert!(matches!(
            mutate(&|c| c["exp"] = json!(now + 3 * 24 * 3600)),
            Err(TokenError::Invalid(_))
        ));
        assert!(matches!(
            mutate(&|c| {
                c.as_object_mut().unwrap().remove("iat");
                c["exp"] = json!(now + 2 * 24 * 3600);
            }),
            Err(TokenError::Invalid(_))
        ));
        assert!(matches!(
            mutate(&|c| c["ref"] = json!(" ")),
            Err(TokenError::Invalid(_))
        ));
        assert_eq!(
            mutate(&|c| c["org"] = json!("beta")),
            Err(TokenError::NotForThisReport("organization"))
        );
        assert_eq!(
            mutate(&|c| c["run"] = json!("run-2")),
            Err(TokenError::NotForThisReport("run"))
        );
        assert_eq!(
            mutate(&|c| c["digest"] = json!("e".repeat(64))),
            Err(TokenError::NotForThisReport("content"))
        );
        // Not a token, or altered.
        assert!(matches!(verify("not-a-token"), Err(TokenError::Invalid(_))));
        let good = token(BILLING_KEY, claims(&digest));
        let (head, sig) = good.rsplit_once('.').unwrap();
        let forged = format!("{}.{}", head.replace('a', "b"), sig);
        assert!(matches!(verify(&forged), Err(TokenError::Invalid(_))));
    }

    #[test]
    fn the_setting_keeps_replaces_or_turns_off_agentux_billing_keys() {
        let digest = "c".repeat(64);
        let pem =
            format!("-----BEGIN PRIVATE KEY-----\n{BILLING_KEY}\n-----END PRIVATE KEY-----\n");
        let token = sign_unlock_token(&pem, "acme", "run-1", &digest, "pay", 10).unwrap();
        // Unset: AgentUX billing's keys, which a test key does not match.
        let built_in = UnlockKeys::from_setting(" ").unwrap().unwrap();
        assert_eq!(built_in.0.len(), AGENTUX_BILLING_KEYS.len());
        assert!(built_in.verify(&token, "acme", "run-1", &digest).is_err());
        // Other keys replace them.
        let replaced = UnlockKeys::from_setting(BILLING_X).unwrap().unwrap();
        assert!(replaced.verify(&token, "acme", "run-1", &digest).is_ok());
        assert!(UnlockKeys::from_setting("off").unwrap().is_none());
        assert!(UnlockKeys::from_setting("AAAA").is_err());
    }

    /// The private key kept for AgentUX billing signs what
    /// [`AGENTUX_BILLING_KEYS`] verifies. Run by whoever holds it:
    /// `AGENTUX_BILLING_KEY_FILE=… cargo test -- --ignored billing_key`.
    #[test]
    #[ignore = "needs AgentUX billing's private key"]
    fn the_billing_key_matches_the_built_in_public_key() {
        let file = std::env::var("AGENTUX_BILLING_KEY_FILE").expect("AGENTUX_BILLING_KEY_FILE");
        let pem = std::fs::read_to_string(file).unwrap();
        let digest = "c".repeat(64);
        let token = sign_unlock_token(&pem, "acme", "run-1", &digest, "check", 1).unwrap();
        assert_eq!(
            UnlockKeys::agentux_billing().verify(&token, "acme", "run-1", &digest),
            Ok("check".into())
        );
    }

    #[test]
    fn unlock_keys_are_ed25519_public_keys() {
        assert!(UnlockKeys::parse("").is_err());
        assert!(UnlockKeys::parse("not base64!").is_err());
        assert!(UnlockKeys::parse("AAAA").is_err());
        assert!(UnlockKeys::parse(&format!("{BILLING_X}, {BILLING_X}=")).is_ok());
    }

    #[test]
    fn signed_unlock_tokens_verify_with_the_public_key() {
        let pem =
            format!("-----BEGIN PRIVATE KEY-----\n{BILLING_KEY}\n-----END PRIVATE KEY-----\n");
        let digest = "a".repeat(64);
        let token = sign_unlock_token(&pem, "acme", "run-1", &digest, "pay_9", 30).unwrap();
        let keys = UnlockKeys::parse(BILLING_X).unwrap();
        assert_eq!(
            keys.verify(&token, "acme", "run-1", &digest),
            Ok("pay_9".into())
        );
        // Signed with another key, it does not verify.
        let other =
            format!("-----BEGIN PRIVATE KEY-----\n{OTHER_KEY}\n-----END PRIVATE KEY-----\n");
        let token = sign_unlock_token(&other, "acme", "run-1", &digest, "pay_9", 30).unwrap();
        assert!(keys.verify(&token, "acme", "run-1", &digest).is_err());

        for (minutes, digest, reference, key) in [
            (0, digest.as_str(), "pay", pem.as_str()),
            (24 * 60 + 1, digest.as_str(), "pay", pem.as_str()),
            (30, "abc", "pay", pem.as_str()),
            (30, digest.as_str(), " ", pem.as_str()),
            (30, digest.as_str(), "pay", "not a key"),
        ] {
            assert!(
                sign_unlock_token(key, "acme", "run-1", digest, reference, minutes).is_err(),
                "{minutes} {digest} {reference:?}"
            );
        }
    }
}
