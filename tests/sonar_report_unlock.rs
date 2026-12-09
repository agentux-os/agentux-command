//! Sonar security & PQC report publishing, teaser redaction, and commercial unlock API.

mod common;

use agentux_command::auth::{NODE_COMMAND, ORGANIZATION_PUBLISH, ORGANIZATION_READ, TokenRequest};
use agentux_command::server::Handler;
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;

use common::call;

#[tokio::test]
async fn sonar_report_teaser_402_unlock_and_full_lifecycle() {
    let handler = Handler::new();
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
    let (status, put_body) = call(
        &app,
        "PUT",
        "/v1/organizations/acme/runs/run-1/sonar-report",
        &writer,
        Some(payload),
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
}
