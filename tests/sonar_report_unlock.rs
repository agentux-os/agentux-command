//! Sonar security & PQC report publishing, teaser redaction, and commercial unlock API.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use agentux_command::auth::{NODE_COMMAND, ORGANIZATION_PUBLISH, ORGANIZATION_READ, TokenRequest};
use agentux_command::definitions::Actor;
use agentux_command::missions::{self, Store as _};
use agentux_command::server::Handler;
use agentux_command::sonar_reports::{self, UnlockKeys};
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::{Value, json};

use common::call;

// Test keys only: the billing system's Ed25519 PKCS#8 private key, and its
// public `x`.
const BILLING_KEY: &str = "MC4CAQAwBQYDK2VwBCIEICy2Y+dO/DWY/cO78Hm9L5pkbLoG+xvMMxRnFx26TKSC";
const BILLING_X: &str = "FZxkw4j_2lIyxTtiZ_eyoGkAwnbQV4rF0Ad2hXqQ-Sg";

/// What the billing system issues once a report is paid for.
fn unlock_token(run: &str, digest: &Value, reference: &str) -> String {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(BILLING_KEY)
        .unwrap();
    let now = Utc::now().timestamp();
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
        &json!({
            "aud": sonar_reports::UNLOCK_AUDIENCE,
            "org": "acme",
            "run": run,
            "digest": digest,
            "ref": reference,
            "iat": now,
            "exp": now + 600,
        }),
        &jsonwebtoken::EncodingKey::from_ed_der(&der),
    )
    .unwrap()
}

async fn seed_run(store: &missions::Memory, run_id: &str) {
    store
        .insert(&missions::Run {
            run_id: run_id.into(),
            organization_id: "acme".into(),
            definition_version: 1,
            mission_id: "audit".into(),
            workflow_id: "audit-v1".into(),
            status: missions::RUNNING.into(),
            step: "agent".into(),
            input: missions::Input {
                mission_id: "audit".into(),
                ..missions::Input::default()
            },
            schedule_id: None,
            scheduled_for: None,
            steps: BTreeMap::new(),
            error: String::new(),
            waiting_reason: String::new(),
            waiting_requirements: None,
            run_at: None,
            created_by: Actor::of("operator:test"),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            revision: 1,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn sonar_report_teaser_402_unlock_and_full_lifecycle() {
    let runs = Arc::new(missions::Memory::default());
    seed_run(&runs, "run-1").await;
    let handler = Handler::new()
        .with_runs(runs)
        .with_sonar_unlock_keys(UnlockKeys::parse(BILLING_X).unwrap());
    let tokens = handler.service_tokens();
    let issue = |caps: &[&str]| TokenRequest {
        name: "t".into(),
        organization_id: "acme".into(),
        capabilities: caps.iter().map(|c| c.to_string()).collect(),
        ..TokenRequest::default()
    };
    let now = Utc::now();
    let reader = tokens
        .issue(issue(&[ORGANIZATION_READ]), now)
        .await
        .unwrap()
        .secret;
    let writer = tokens
        .issue(issue(&[NODE_COMMAND]), now)
        .await
        .unwrap()
        .secret;
    let publisher = tokens
        .issue(issue(&[ORGANIZATION_READ, ORGANIZATION_PUBLISH]), now)
        .await
        .unwrap()
        .secret;

    let app = handler.router();

    // Missing report returns 404.
    let (status, _) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs/run-1/sonar-report",
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Publish report via PUT.
    let payload = json!({
        "scannedFiles": 24,
        "findings": [
            {
                "findingId": "f-pqc-1",
                "severity": "high",
                "sector": "crypto-pqc",
                "title": "RSA-2048 key exchange",
                "category": "Post-Quantum Cryptography",
                "target": "nginx/edge.conf:14",
                "remediationSummary": "Use X25519MLKEM768",
                "pqc": { "hndlRisk": "p0" }
            }
        ],
        "cbom": { "bomFormat": "CycloneDX", "specVersion": "1.6" }
    });
    // Only to a run the organization has.
    let (status, _) = call(
        &app,
        "PUT",
        "/v1/organizations/acme/runs/run-404/sonar-report",
        &writer,
        Some(payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, put_body) = call(
        &app,
        "PUT",
        "/v1/organizations/acme/runs/run-1/sonar-report",
        &writer,
        Some(payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(put_body["mode"], "teaser");
    assert_eq!(put_body["postureScore"], 90);
    assert_eq!(put_body["pqcReadinessScore"], 85);
    assert_eq!(put_body["hndlP0"], 1);
    assert!(put_body["findings"][0].get("target").is_none());

    // Reader gets redacted teaser (200) and 402 Payment Required on ?mode=full.
    let (status, teaser) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs/run-1/sonar-report?mode=teaser",
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(teaser.get("cbom").is_none());

    let (status, locked) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs/run-1/sonar-report?mode=full",
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(locked["error"], "report_locked");
    assert_eq!(locked["unlockRequired"], true);

    let paid = unlock_token("run-1", &put_body["digestSha256"], "stripe_cs_test_1");
    let unlock = |token: String, who: &str| {
        let (app, who) = (app.clone(), who.to_string());
        async move {
            call(
                &app,
                "POST",
                "/v1/organizations/acme/runs/run-1/sonar-report/unlock",
                &who,
                Some(json!({ "unlockToken": token })),
            )
            .await
        }
    };

    // Reader without ORGANIZATION_PUBLISH cannot unlock (403).
    assert_eq!(unlock(paid.clone(), &reader).await.0, StatusCode::FORBIDDEN);
    // No token, a token that is not one, or one for other content or another run.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs/run-1/sonar-report/unlock",
        &publisher,
        Some(json!({ "unlockRef": "stripe_cs_test_1" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        unlock("forged".into(), &publisher).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = unlock(
        unlock_token("run-1", &json!("0".repeat(64)), "x"),
        &publisher,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.to_string().contains("content"), "{body}");
    let (status, _) = unlock(
        unlock_token("run-2", &put_body["digestSha256"], "x"),
        &publisher,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, still) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs/run-1/sonar-report?mode=full",
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{still}");

    // Publisher unlocks the report with the paid token (200).
    let (status, unlocked) = unlock(paid.clone(), &publisher).await;
    assert_eq!(status, StatusCode::OK, "{unlocked}");
    assert_eq!(unlocked["unlocked"], true);
    assert_eq!(unlocked["unlockRef"], "stripe_cs_test_1");

    // ?mode=full now returns 200 with targets and CycloneDX CBOM.
    let (status, full) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs/run-1/sonar-report?mode=full",
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(full["mode"], "full");
    assert_eq!(full["findings"][0]["target"], "nginx/edge.conf:14");
    assert_eq!(full["cbom"]["bomFormat"], "CycloneDX");

    // Publishing the same content again keeps the unlock. Other content
    // locks the report again.
    let (status, same) = call(
        &app,
        "PUT",
        "/v1/organizations/acme/runs/run-1/sonar-report",
        &writer,
        Some(payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(same["unlocked"], true);
    let mut swapped = payload.clone();
    swapped["findings"][0]["target"] = json!("api/other.rs:1");
    let (status, relocked) = call(
        &app,
        "PUT",
        "/v1/organizations/acme/runs/run-1/sonar-report",
        &writer,
        Some(swapped),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(relocked["unlocked"], false);
    // The token paid for the earlier content does not unlock this one.
    assert_eq!(unlock(paid, &publisher).await.0, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs/run-1/sonar-report?mode=full",
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);

    // Publishing and unlocking are in the audit trail, the unlock once.
    let (_, events) = call(
        &app,
        "GET",
        "/v1/organizations/acme/events?limit=200",
        "demo-leader",
        None,
    )
    .await;
    let audit: Vec<&Value> = events["events"]
        .as_array()
        .unwrap_or_else(|| panic!("{events}"))
        .iter()
        .map(|logged| &logged["event"])
        .collect();
    let count = |kind: &str| audit.iter().filter(|e| e["eventType"] == kind).count();
    assert_eq!(count("sonar.report.published"), 3, "{audit:?}");
    assert_eq!(count("sonar.report.unlocked"), 1, "{audit:?}");
    let unlocked = audit
        .iter()
        .find(|e| e["eventType"] == "sonar.report.unlocked")
        .unwrap();
    assert_eq!(unlocked["data"]["runId"], "run-1");
    assert_eq!(unlocked["data"]["unlockRef"], "stripe_cs_test_1");
}

#[tokio::test]
async fn without_unlock_keys_nothing_is_unlocked() {
    let runs = Arc::new(missions::Memory::default());
    seed_run(&runs, "run-1").await;
    let handler = Handler::new().with_runs(runs);
    let publisher = handler
        .service_tokens()
        .issue(
            TokenRequest {
                name: "t".into(),
                organization_id: "acme".into(),
                capabilities: vec![ORGANIZATION_READ.into(), ORGANIZATION_PUBLISH.into()],
                ..TokenRequest::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let app = handler.router();
    let (status, report) = call(
        &app,
        "PUT",
        "/v1/organizations/acme/runs/run-1/sonar-report",
        &publisher,
        Some(json!({ "findings": [{ "findingId": "f-1", "severity": "low" }] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let (status, body) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs/run-1/sonar-report/unlock",
        &publisher,
        Some(json!({ "unlockToken": unlock_token("run-1", &report["digestSha256"], "x") })),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}
