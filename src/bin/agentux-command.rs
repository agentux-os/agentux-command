//! The AgentUX Command server.
//!
//! `agentux-command` serves the API. `agentux-command token issue …` issues
//! an operator service token straight in the database, for the first
//! administrator (later ones come from the API):
//!
//!   agentux-command token issue --organization acme --name admin \
//!       --capabilities auth.admin,organization.read,node.enroll,node.command,approval.decide
//!
//! `agentux-command check` verifies the database (after a restore): every
//! organization's projection against its event log, and what it holds.
//!
//! `agentux-command sonar-unlock-token …` signs the token that unlocks a paid
//! Sonar report, with the billing key, for when a payment is confirmed by
//! hand. It needs no database:
//!
//!   agentux-command sonar-unlock-token --key billing.pem --organization acme \
//!       --run run-1 --digest <digestSha256> --ref <payment reference>

use std::process::ExitCode;
use std::sync::Arc;

use agentux_command::server::{Handler, parse_node_tokens};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("token") => token(&args[1..]).await,
        Some("check") => check().await,
        Some("prune-events") => prune_events(&args[1..]).await,
        Some("sonar-unlock-token") => sonar_unlock_token(&args[1..]),
        Some(other) => Err(format!(
            "unknown command {other:?} (try: token issue, check, prune-events, sonar-unlock-token)"
        )),
        None => run().await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agentux-command: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let address = match env("AGENTUX_COMMAND_ADDR") {
        a if a.is_empty() => "0.0.0.0:8080".to_string(),
        // ":8080": every interface.
        a if a.starts_with(':') => format!("0.0.0.0{a}"),
        a => a,
    };
    let public_url = env("AGENTUX_COMMAND_PUBLIC_URL");
    let insecure_demo_tokens = env("AGENTUX_COMMAND_INSECURE_DEMO_TOKENS") == "1";
    let insecure_open_nodes = env("AGENTUX_COMMAND_INSECURE_OPEN_NODES") == "1";
    validate_insecure_modes(
        insecure_demo_tokens,
        insecure_open_nodes,
        env("AGENTUX_COMMAND_DEVELOPMENT_MODE") == "1",
        &address,
        &public_url,
        !env("AGENTUX_COMMAND_OIDC_ISSUER").is_empty(),
    )?;
    let database_url = env("AGENTUX_COMMAND_DATABASE_URL");
    let startup = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        Handler::postgres(&database_url),
    );
    let mut handler = startup
        .await
        .map_err(|_| "the database did not answer within 30 s".to_string())??;
    match agentux_command::secrets::env_or_file(
        "AGENTUX_COMMAND_METRICS_TOKEN",
        "AGENTUX_COMMAND_METRICS_TOKEN_FILE",
    )? {
        agentux_command::secrets::EnvOrFile::Unset => {}
        agentux_command::secrets::EnvOrFile::Value(metrics_token) => {
            eprintln!("the protected /metrics endpoint is enabled");
            handler = handler.with_metrics_token(&metrics_token)?;
        }
        agentux_command::secrets::EnvOrFile::File(path) => {
            eprintln!("the protected /metrics endpoint is enabled");
            handler = handler.with_metrics_token_file(path)?;
        }
    }
    handler = handler
        .with_event_retention_enabled(!env("AGENTUX_COMMAND_EVENT_RETENTION_DAYS").is_empty());
    // Each node authenticates with its own token: node-1=token,node-2=token.
    match agentux_command::secrets::env_or_file(
        "AGENTUX_COMMAND_NODE_TOKENS",
        "AGENTUX_COMMAND_NODE_TOKENS_FILE",
    )? {
        agentux_command::secrets::EnvOrFile::Unset => {}
        agentux_command::secrets::EnvOrFile::Value(raw) => {
            let tokens = parse_node_tokens(&raw);
            if !tokens.is_empty() {
                handler = handler.with_node_tokens(tokens);
            }
        }
        agentux_command::secrets::EnvOrFile::File(path) => {
            handler = handler.with_node_tokens_file(path)?;
        }
    }
    if insecure_demo_tokens {
        eprintln!(
            "AGENTUX_COMMAND_INSECURE_DEMO_TOKENS=1: demo-leader and demo-observer are accepted"
        );
        handler = handler.with_demo_tokens(true);
    }
    if insecure_open_nodes {
        eprintln!("AGENTUX_COMMAND_INSECURE_OPEN_NODES=1: nodes that never enrolled may report");
        handler = handler.with_open_nodes(true);
    }
    // AgentUX Office at /office/, from an agentux-office bundle (the image
    // ships one).
    let office_dir = env("AGENTUX_COMMAND_OFFICE_DIR");
    if !office_dir.is_empty() {
        let dir = std::path::PathBuf::from(&office_dir);
        if !dir.join("index.html").is_file() {
            return Err(format!(
                "AGENTUX_COMMAND_OFFICE_DIR {office_dir} has no index.html"
            ));
        }
        eprintln!("AgentUX Office is served at /office/ from {office_dir}");
        handler = handler.with_office_dir(dir, &env("AGENTUX_COMMAND_OFFICE_ORGANIZATION"));
    }
    // AgentUX Command console at /console/ from a released bundle.
    let console_dir = env("AGENTUX_COMMAND_CONSOLE_DIR");
    if !console_dir.is_empty() {
        let dir = std::path::PathBuf::from(&console_dir);
        if !dir.join("index.html").is_file() {
            return Err(format!(
                "AGENTUX_COMMAND_CONSOLE_DIR {console_dir} has no index.html"
            ));
        }
        eprintln!("AgentUX Command console is served at /console/ from {console_dir}");
        handler = handler.with_console_dir(dir);
    }
    if !public_url.is_empty() {
        handler = handler.with_public_url(&public_url);
    }
    let node_url = env("AGENTUX_COMMAND_NODE_URL");
    if !node_url.is_empty() {
        let parsed = url::Url::parse(&node_url)
            .map_err(|e| format!("AGENTUX_COMMAND_NODE_URL {node_url:?}: {e}"))?;
        if parsed.scheme() != "https" {
            return Err(
                "AGENTUX_COMMAND_NODE_URL must be https: nodes reach Command's own TLS there"
                    .into(),
            );
        }
        handler = handler.with_node_url(&node_url);
    }
    // A2A at the edge (agentux ADR 0025): off unless turned on, and then
    // only behind this server's own HTTPS address, which its card names.
    match env("AGENTUX_COMMAND_A2A").as_str() {
        "" | "off" => {}
        "on" => {
            if !public_url.starts_with("https://") {
                return Err(
                    "AGENTUX_COMMAND_A2A=on needs an https AGENTUX_COMMAND_PUBLIC_URL".into(),
                );
            }
            let mut config = agentux_command::a2a::Config::default();
            let max = env("AGENTUX_COMMAND_A2A_MAX_ACTIVE_TASKS");
            if !max.is_empty() {
                config.max_active_per_principal = max
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("AGENTUX_COMMAND_A2A_MAX_ACTIVE_TASKS is a positive number")?;
            }
            eprintln!("A2A is served at {public_url}/a2a/<organization>");
            handler = handler.with_a2a(config);
        }
        other => return Err(format!("AGENTUX_COMMAND_A2A is on or off, not {other:?}")),
    }
    // Delegate steps calling external agents (agentux ADR 0029): off unless
    // turned on, with the directory their credentials are files in.
    match env("AGENTUX_COMMAND_A2A_OUTBOUND").as_str() {
        "" | "off" => {}
        "on" => {
            let dir = env("AGENTUX_COMMAND_A2A_SECRETS_DIR");
            if dir.is_empty() || !std::path::Path::new(&dir).is_dir() {
                return Err("AGENTUX_COMMAND_A2A_OUTBOUND=on needs AGENTUX_COMMAND_A2A_SECRETS_DIR, a directory".into());
            }
            let mut config = agentux_command::delegation::Config::default();
            let max = env("AGENTUX_COMMAND_A2A_MAX_DELEGATIONS");
            if !max.is_empty() {
                config.max_in_flight = max
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("AGENTUX_COMMAND_A2A_MAX_DELEGATIONS is a positive number")?;
            }
            eprintln!("delegate steps may call the external agents organizations declare");
            handler = handler.with_delegation(
                std::sync::Arc::new(agentux_command::delegation::Https::new(dir.into())),
                config,
            );
        }
        other => {
            return Err(format!(
                "AGENTUX_COMMAND_A2A_OUTBOUND is on or off, not {other:?}"
            ));
        }
    }
    // Sonar report unlocks: AgentUX billing's public keys, built in, unless
    // replaced by other keys or turned off.
    match agentux_command::sonar_reports::UnlockKeys::from_setting(&env(
        "AGENTUX_COMMAND_SONAR_UNLOCK_KEYS",
    ))
    .map_err(|e| format!("AGENTUX_COMMAND_SONAR_UNLOCK_KEYS: {e}"))?
    {
        Some(keys) => handler = handler.with_sonar_unlock_keys(keys),
        None => eprintln!("sonar report unlocking is off"),
    }
    // Command's keys (agentux-protocol ADR 0022): both files or neither.
    match (
        env("AGENTUX_COMMAND_SIGNING_KEY_FILE"),
        env("AGENTUX_COMMAND_NODE_CA_CERTIFICATE_FILE"),
    ) {
        (key, certificate) if key.is_empty() && certificate.is_empty() => {
            eprintln!("no command-signing key: commands to nodes are not signed")
        }
        (key, certificate) if key.is_empty() || certificate.is_empty() => {
            return Err(
                "AGENTUX_COMMAND_SIGNING_KEY_FILE and AGENTUX_COMMAND_NODE_CA_CERTIFICATE_FILE go together"
                    .into(),
            );
        }
        (key, certificate) => {
            let keys = agentux_command::keys::Signing::read(
                std::path::Path::new(&key),
                std::path::Path::new(&certificate),
            )
            .map_err(|e| format!("Command's keys: {e}"))?;
            eprintln!("signing commands to nodes; trust anchor {}", keys.anchor());
            handler = handler.with_command_keys(keys);
        }
    }
    // The node CA's key (agentux ADR 0031): Command issues node
    // certificates, and with its own TLS asks nodes for them.
    let ca_key = env("AGENTUX_COMMAND_NODE_CA_KEY_FILE");
    let node_ca = if ca_key.is_empty() {
        None
    } else {
        let certificate = env("AGENTUX_COMMAND_NODE_CA_CERTIFICATE_FILE");
        if certificate.is_empty() {
            return Err(
                "AGENTUX_COMMAND_NODE_CA_KEY_FILE needs AGENTUX_COMMAND_NODE_CA_CERTIFICATE_FILE"
                    .into(),
            );
        }
        let ca = agentux_command::keys::NodeCa::read(
            std::path::Path::new(&ca_key),
            std::path::Path::new(&certificate),
        )
        .map_err(|e| format!("the node CA: {e}"))?;
        let certificate = ca.certificate().to_vec();
        handler = handler.with_node_ca(ca);
        eprintln!("issuing node certificates");
        Some(certificate)
    };
    if let Some(provider) = oidc_from_env(&public_url)? {
        eprintln!(
            "operators sign in with {}",
            env("AGENTUX_COMMAND_OIDC_ISSUER")
        );
        handler = handler.with_oidc(provider);
    }
    // Event retention, when an operator turned it on: once a day, archive and
    // prune what is older than the retention (ADR-free default: keep all).
    let retention = env("AGENTUX_COMMAND_EVENT_RETENTION_DAYS");
    if !retention.is_empty() {
        let days: i64 = retention
            .parse()
            .map_err(|_| "AGENTUX_COMMAND_EVENT_RETENTION_DAYS is a number of days".to_string())?;
        let archive = env("AGENTUX_COMMAND_EVENT_ARCHIVE_DIR");
        if archive.is_empty() {
            return Err("AGENTUX_COMMAND_EVENT_RETENTION_DAYS needs AGENTUX_COMMAND_EVENT_ARCHIVE_DIR: pruned events are archived first".into());
        }
        if days < agentux_command::office::retention::MINIMUM_RETENTION_DAYS {
            return Err(format!(
                "AGENTUX_COMMAND_EVENT_RETENTION_DAYS must be at least {}",
                agentux_command::office::retention::MINIMUM_RETENTION_DAYS
            ));
        }
        let pool = agentux_command::office::open_postgres(&database_url)
            .await
            .map_err(|e| e.to_string())?;
        eprintln!("events older than {days} days are archived to {archive} and pruned daily");
        tokio::spawn(async move {
            loop {
                let cutoff = chrono::Utc::now() - chrono::Duration::days(days);
                match agentux_command::office::retention::prune(
                    &pool,
                    cutoff,
                    std::path::Path::new(&archive),
                    false,
                )
                .await
                {
                    Ok(report) => {
                        let events: u64 = report.iter().map(|r| r.events).sum();
                        if events > 0 {
                            eprintln!(
                                "agentux-command: archived and pruned {events} events older than {cutoff}"
                            );
                        }
                    }
                    Err(e) => eprintln!("agentux-command: event retention: {e}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(24 * 3600)).await;
            }
        });
    }
    // Events go to a webhook when one is set; the outbox is kept either way.
    let events_url = env("AGENTUX_COMMAND_EVENTS_URL");
    let sink: Option<Arc<dyn agentux_command::outbox::Sink>> = if events_url.is_empty() {
        None
    } else {
        eprintln!("events are delivered to {events_url}");
        let webhook = match agentux_command::secrets::env_or_file(
            "AGENTUX_COMMAND_EVENTS_TOKEN",
            "AGENTUX_COMMAND_EVENTS_TOKEN_FILE",
        )? {
            agentux_command::secrets::EnvOrFile::Unset => {
                agentux_command::outbox::Webhook::new(&events_url, None)?
            }
            agentux_command::secrets::EnvOrFile::Value(token) => {
                agentux_command::outbox::Webhook::new(&events_url, Some(token))?
            }
            agentux_command::secrets::EnvOrFile::File(path) => {
                agentux_command::outbox::Webhook::with_token_file(&events_url, path)?
            }
        };
        Some(Arc::new(webhook))
    };
    handler = handler.deliver_events(sink);
    // Organizations' notification channels: their secrets (webhook URLs,
    // SMTP settings) are files here, read at each send.
    let secrets = env("AGENTUX_COMMAND_CHANNEL_SECRETS_DIR");
    if !secrets.is_empty() && !std::path::Path::new(&secrets).is_dir() {
        return Err(format!(
            "AGENTUX_COMMAND_CHANNEL_SECRETS_DIR {secrets} is not a directory"
        ));
    }
    if public_url.is_empty() {
        eprintln!("notifications carry no approval links: AGENTUX_COMMAND_PUBLIC_URL is not set");
    }
    handler = handler.notify_through(Arc::new(agentux_command::notify::channels::Channels::new(
        (!secrets.is_empty()).then(|| std::path::PathBuf::from(&secrets)),
    )));
    eprintln!("agentux-command instance {}", handler.instance_id());

    // HTTPS served by Command itself, with a post-quantum key exchange, when
    // it is given a certificate; plain HTTP behind a TLS terminator otherwise.
    let tls = match (
        env("AGENTUX_COMMAND_TLS_CERT_FILE"),
        env("AGENTUX_COMMAND_TLS_KEY_FILE"),
    ) {
        (cert, key) if cert.is_empty() && key.is_empty() => None,
        (cert, key) if cert.is_empty() || key.is_empty() => {
            return Err(
                "AGENTUX_COMMAND_TLS_CERT_FILE and AGENTUX_COMMAND_TLS_KEY_FILE go together".into(),
            );
        }
        (cert, key) => Some(Arc::new(agentux_command::tls::ReloadingCert::load(
            cert, key,
        )?)),
    };
    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .map_err(|e| format!("listen on {address}: {e}"))?;
    if tls.is_some() {
        handler = handler.with_https();
    }
    let router = handler.router();
    match tls {
        Some(cert) => {
            eprintln!("agentux-command listening on {address} (HTTPS, X25519MLKEM768 preferred)");
            let config = match &node_ca {
                Some(ca) => {
                    eprintln!("nodes may authenticate with their certificates");
                    agentux_command::tls::server_config_with_nodes(cert, ca)?
                }
                None => agentux_command::tls::server_config(cert),
            };
            let listener = agentux_command::tls::TlsListener::new(listener, config);
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<agentux_command::tls::Peer>(),
            )
            .with_graceful_shutdown(shutdown())
            .await
            .map_err(|e| e.to_string())
        }
        None => {
            eprintln!("agentux-command listening on {address}");
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown())
                .await
                .map_err(|e| e.to_string())
        }
    }
}

fn validate_insecure_modes(
    demo_tokens: bool,
    open_nodes: bool,
    development_mode: bool,
    address: &str,
    public_url: &str,
    oidc_configured: bool,
) -> Result<(), String> {
    if !demo_tokens && !open_nodes {
        return Ok(());
    }
    if !development_mode {
        return Err(
            "AGENTUX_COMMAND_INSECURE_* requires AGENTUX_COMMAND_DEVELOPMENT_MODE=1".into(),
        );
    }
    let loopback = address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback());
    if !loopback || !public_url.is_empty() || oidc_configured {
        return Err("insecure development modes require a loopback bind and must not be combined with AGENTUX_COMMAND_PUBLIC_URL or OIDC".into());
    }
    Ok(())
}

/// Ctrl-C, or SIGTERM from systemd or Podman.
async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("a SIGTERM handler");
        tokio::select! {
            _ = interrupt => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = interrupt.await;
}

/// `check`: connects to the database (migrating it if needed), rebuilds
/// every organization's Office projection from its event log and compares
/// it with the stored one, and prints what the database holds as JSON. Exits
/// non-zero if a projection differs: run it after a restore.
async fn check() -> Result<(), String> {
    use agentux_command::office::{self, PostgresStore};
    let database_url = std::env::var("AGENTUX_COMMAND_DATABASE_URL").unwrap_or_default();
    let pool = office::open_postgres(&database_url)
        .await
        .map_err(|e| e.to_string())?;
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let count = |table: &'static str| {
        let client = &client;
        async move {
            client
                .query_one(&format!("SELECT count(*) FROM {table}"), &[])
                .await
                .map(|row| row.get::<_, i64>(0))
                .map_err(|e| format!("count {table}: {e}"))
        }
    };
    let organizations: Vec<String> = client
        .query(
            "SELECT organization_id FROM office_projections ORDER BY organization_id",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?
        .iter()
        .map(|row| row.get(0))
        .collect();
    let store = PostgresStore::new(pool.clone());
    let mut differing = Vec::new();
    for organization in &organizations {
        if let Err(e) = store.verify_projection(organization).await {
            differing.push(format!("{organization}: {e}"));
        }
    }
    let migration: i32 = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0) FROM command_schema_migrations",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    let report = serde_json::json!({
        "migration": migration,
        "organizations": organizations.len(),
        "events": count("office_events").await?,
        "definitions": count("organization_definitions").await?,
        "runs": count("mission_runs").await?,
        "nodes": count("node_state").await?,
        "enrolledNodes": count("node_credentials").await?,
        "serviceTokens": count("service_tokens").await?,
        "projectionsVerified": differing.is_empty(),
    });
    println!("{report}");
    if differing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "projections differ from their event log: {}",
            differing.join("; ")
        ))
    }
}

/// `prune-events --older-than-days N --archive DIR [--dry-run]`: archives
/// and deletes the events every organization took more than N days ago
/// (at least 30), keeping each projection verifiable through its checkpoint.
/// Prints what it did as JSON. Nothing is pruned unless this runs.
async fn prune_events(args: &[String]) -> Result<(), String> {
    let usage = "usage: agentux-command prune-events --older-than-days N --archive DIR [--dry-run]";
    let (mut days, mut archive, mut dry_run) = (None::<i64>, None::<String>, false);
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--older-than-days" => {
                days = Some(rest.next().and_then(|v| v.parse().ok()).ok_or(usage)?)
            }
            "--archive" => archive = Some(rest.next().ok_or(usage)?.clone()),
            "--dry-run" => dry_run = true,
            _ => return Err(usage.into()),
        }
    }
    let (Some(days), Some(archive)) = (days, archive) else {
        return Err(usage.into());
    };
    let database_url = std::env::var("AGENTUX_COMMAND_DATABASE_URL").unwrap_or_default();
    let pool = agentux_command::office::open_postgres(&database_url)
        .await
        .map_err(|e| e.to_string())?;
    let cutoff = chrono::Utc::now() - chrono::Duration::days(days);
    let report = agentux_command::office::retention::prune(
        &pool,
        cutoff,
        std::path::Path::new(&archive),
        dry_run,
    )
    .await
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({"cutoff": cutoff, "dryRun": dry_run, "organizations": report})
    );
    Ok(())
}

/// `sonar-unlock-token --key FILE --organization ORG --run RUN --digest HEX
/// --ref REF [--minutes N]`: prints a signed unlock token.
fn sonar_unlock_token(args: &[String]) -> Result<(), String> {
    let usage = "usage: agentux-command sonar-unlock-token --key FILE --organization ORG --run RUN --digest HEX --ref REF [--minutes N]";
    let (mut key, mut org, mut run, mut digest, mut reference) = (
        None,
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    let mut minutes = 60;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().ok_or(usage)?;
        match flag.as_str() {
            "--key" => key = Some(value.clone()),
            "--organization" => org = value.clone(),
            "--run" => run = value.clone(),
            "--digest" => digest = value.clone(),
            "--ref" => reference = value.clone(),
            "--minutes" => minutes = value.parse().map_err(|_| usage)?,
            _ => return Err(usage.into()),
        }
    }
    let key = key.ok_or(usage)?;
    let pem = std::fs::read_to_string(&key).map_err(|e| format!("{key}: {e}"))?;
    let token = agentux_command::sonar_reports::sign_unlock_token(
        &pem, &org, &run, &digest, &reference, minutes,
    )?;
    eprintln!("unlock token for {org} run {run}, payment {reference}, valid {minutes} minutes:");
    println!("{token}");
    Ok(())
}

/// `token issue --organization ORG --name NAME --capabilities A,B [--days N]`:
/// issues a service token in the database and prints it once.
async fn token(args: &[String]) -> Result<(), String> {
    let usage = "usage: agentux-command token issue --organization ORG --name NAME --capabilities A,B [--days N]";
    if args.first().map(String::as_str) != Some("issue") {
        return Err(usage.into());
    }
    let mut request = agentux_command::auth::TokenRequest {
        created_by: "agentux-command token issue".into(),
        ..Default::default()
    };
    let mut rest = args[1..].iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().ok_or(usage)?;
        match flag.as_str() {
            "--organization" => request.organization_id = value.clone(),
            "--name" => request.name = value.clone(),
            "--capabilities" => {
                request.capabilities = value.split(',').map(|c| c.trim().to_string()).collect()
            }
            "--days" => request.days = Some(value.parse().map_err(|_| usage)?),
            _ => return Err(usage.into()),
        }
    }
    let database_url = std::env::var("AGENTUX_COMMAND_DATABASE_URL").unwrap_or_default();
    let handler = Handler::postgres(&database_url).await?;
    let issued = handler
        .service_tokens()
        .issue(request, chrono::Utc::now())
        .await
        .map_err(|e| e.to_string())?;
    eprintln!(
        "issued {} ({}) in {} with {}; it is shown once:",
        issued.token.id,
        issued.token.name,
        issued.token.organization_id,
        issued.token.capabilities.join(", ")
    );
    println!("{}", issued.secret);
    Ok(())
}

/// OIDC sign-in from the environment, when AGENTUX_COMMAND_OIDC_ISSUER is
/// set: the client (ID, secret), the role map (a JSON file), the groups
/// claim and the scopes. The callback is <public URL>/v1/auth/callback.
fn oidc_from_env(public_url: &str) -> Result<Option<agentux_command::oidc::Oidc>, String> {
    use agentux_command::oidc::{Config, Oidc, RoleMap};
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let issuer = env("AGENTUX_COMMAND_OIDC_ISSUER");
    if issuer.is_empty() {
        return Ok(None);
    }
    if public_url.is_empty() {
        return Err(
            "AGENTUX_COMMAND_OIDC_ISSUER needs AGENTUX_COMMAND_PUBLIC_URL (the callback address)"
                .into(),
        );
    }
    let roles_file = env("AGENTUX_COMMAND_OIDC_ROLES");
    if roles_file.is_empty() {
        return Err(
            "AGENTUX_COMMAND_OIDC_ROLES must name the role map (groups to capabilities)".into(),
        );
    }
    let roles = std::fs::read_to_string(&roles_file).map_err(|e| format!("{roles_file}: {e}"))?;
    let roles = RoleMap::parse(&roles).map_err(|e| format!("{roles_file}: {e}"))?;
    let scopes = match env("AGENTUX_COMMAND_OIDC_SCOPES") {
        s if s.is_empty() => "openid profile email groups".to_string(),
        s => s,
    };
    let groups_claim = match env("AGENTUX_COMMAND_OIDC_GROUPS_CLAIM") {
        c if c.is_empty() => "groups".to_string(),
        c => c,
    };
    let secret_source = agentux_command::secrets::env_or_file(
        "AGENTUX_COMMAND_OIDC_CLIENT_SECRET",
        "AGENTUX_COMMAND_OIDC_CLIENT_SECRET_FILE",
    )?;
    let (client_secret, secret_file) = match secret_source {
        agentux_command::secrets::EnvOrFile::Unset => (String::new(), None),
        agentux_command::secrets::EnvOrFile::Value(value) => (value, None),
        agentux_command::secrets::EnvOrFile::File(path) => (String::new(), Some(path)),
    };
    let config = Config {
        issuer,
        client_id: env("AGENTUX_COMMAND_OIDC_CLIENT_ID"),
        client_secret,
        redirect_url: format!("{}/v1/auth/callback", public_url.trim_end_matches('/')),
        scopes: scopes.split_whitespace().map(str::to_string).collect(),
        groups_claim,
        roles,
    };
    let oidc = match secret_file {
        Some(path) => Oidc::with_client_secret_file(config, path),
        None => Oidc::new(config),
    };
    oidc.map(Some).map_err(|e| e.to_string())
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn production_rejects_insecure_development_modes() {
        assert!(validate_insecure_modes(true, false, false, "0.0.0.0:8080", "", false).is_err());
        assert!(validate_insecure_modes(false, true, false, "0.0.0.0:8080", "", false).is_err());
    }

    #[test]
    fn insecure_modes_require_an_explicit_loopback_development_server() {
        assert!(validate_insecure_modes(true, true, true, "127.0.0.1:8080", "", false).is_ok());
        assert!(validate_insecure_modes(true, false, true, "0.0.0.0:8080", "", false).is_err());
        assert!(
            validate_insecure_modes(
                true,
                false,
                true,
                "127.0.0.1:8080",
                "https://command.example",
                false
            )
            .is_err()
        );
        assert!(validate_insecure_modes(true, false, true, "127.0.0.1:8080", "", true).is_err());
    }
}
