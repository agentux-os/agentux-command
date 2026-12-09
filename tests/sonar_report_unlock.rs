//! Sonar security & PQC report publishing, teaser redaction, and commercial unlock API.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use agentux_command::auth::{NODE_COMMAND, ORGANIZATION_PUBLISH, ORGANIZATION_READ, TokenRequest};
use agentux_command::definitions::Actor;
use agentux_command::missions::{self, Store as _};
use agentux_command::server::Handler;
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::{Value, json};

use common::call;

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
    let handler = Handler::new().with_runs(runs);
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

    // Reader without ORGANIZATION_PUBLISH cannot unlock (403).
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs/run-1/sonar-report/unlock",
        &reader,
        Some(json!({ "unlockRef": "stripe_cs_test_1" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Publisher unlocks report (200).
    let (status, unlocked) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs/run-1/sonar-report/unlock",
        &publisher,
        Some(json!({ "unlockRef": "stripe_cs_test_1" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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
