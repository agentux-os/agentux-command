//! Sonar security & PQC readiness report storage and commercial entitlement unlock.
//!
//! Each run's audit findings and CycloneDX CBOM can be published once, previewed
//! as a redacted Executive Snapshot (`mode=teaser`), and unlocked (`POST /unlock`)
//! before `mode=full` reveals exact targets, remediation guidance, and CBOM.
//!
//! An unlock belongs to the content it was granted for: publishing different
//! findings or CBOM to the same run locks the report again. The `unlockRef`
//! is recorded, not verified against a payment provider yet.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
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

pub type StoreResult<T> = std::result::Result<T, String>;

/// Where reports and their unlocks are kept.
#[async_trait]
pub trait Store: Send + Sync {
    /// Keeps `record` for its run, replacing the one there. The unlock stays
    /// only if the content (its digest) is the same.
    async fn put(&self, record: SonarReportRecord) -> StoreResult<SonarReportRecord>;
    async fn get(&self, org: &str, run: &str) -> StoreResult<Option<SonarReportRecord>>;
    /// Unlocks the run's report; the first unlock stays. `None` without a report.
    async fn unlock(
        &self,
        org: &str,
        run: &str,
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
        unlock_ref: String,
    ) -> StoreResult<Option<SonarReportRecord>> {
        let mut guard = self.lock();
        let Some(rec) = guard.get_mut(&(org.to_string(), run.to_string())) else {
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
        unlock_ref: String,
    ) -> StoreResult<Option<SonarReportRecord>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!(
                    "UPDATE sonar_reports SET
                         unlock_ref = COALESCE(unlock_ref, $3),
                         unlocked_at = COALESCE(unlocked_at, $4)
                     WHERE organization_id = $1 AND run_id = $2
                     RETURNING {COLUMNS}"
                ),
                &[&org, &run, &unlock_ref, &chrono::Utc::now()],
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
            .unlock("acme", "run-1", "stripe_pi_123".into())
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
        store
            .unlock("acme", "run-1", "stripe_pi_456".into())
            .await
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
                .unlock("acme", "run-2", "x".into())
                .await
                .unwrap()
                .is_none()
        );
    }
}
