use std::net::SocketAddr;
use std::process::ExitCode;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::routing::{any, get};
use axum::{Json, Router};
use gm_miner_attestd::near_verify::{
    target_for_model, NearVerifier, ReplicaTally, GATEWAY_HOST, TARGETS,
};
use gm_miner_attestd::upstream_proxy::option_value;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

const BIND_ADDR: &str = "127.0.0.1:8082";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "NEAR verification proxy failed");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("install rustls ring provider"))?;
    let verifier = tokio::task::spawn_blocking(NearVerifier::new).await??;
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if let Some(output) = option_value(&arguments, "--checkpoint-candidate")? {
        return collect(verifier, &arguments, output).await;
    }
    if arguments.iter().any(|argument| argument == "--verify-once") {
        return verify_once(&verifier, &arguments).await;
    }
    serve(verifier).await
}

async fn collect(verifier: NearVerifier, arguments: &[String], output: &str) -> Result<()> {
    let allowlist = read_allowlist(arguments).await?;
    let addresses = gateway_addresses().await?;
    verifier
        .checkpoint_candidate(
            &addresses,
            gm_miner_attestd::near_verify::Collection {
                target: option_value(arguments, "--model")?
                    .and_then(gm_miner_attestd::near_verify::target_for_model)
                    .context("checkpoint collection requires a supported --model")?,
                allowlist: &allowlist,
                previous: option_value(arguments, "--previous-checkpoint")?
                    .map(std::path::Path::new),
                output: std::path::Path::new(output),
                directory: option_value(arguments, "--evidence-directory")?
                    .map(std::path::Path::new),
            },
        )
        .await
}

async fn read_allowlist(arguments: &[String]) -> Result<String> {
    let path = option_value(arguments, "--allowlist")?.context("missing --allowlist")?;
    tokio::fs::read_to_string(path)
        .await
        .context("read reviewed NEAR policy")
}

async fn gateway_addresses() -> Result<Vec<std::net::IpAddr>> {
    let addresses: std::collections::BTreeSet<_> = tokio::net::lookup_host((GATEWAY_HOST, 443))
        .await?
        .map(|addr| addr.ip())
        .collect();
    Ok(addresses.into_iter().collect())
}

async fn verify_once(verifier: &NearVerifier, arguments: &[String]) -> Result<()> {
    let selected_model = option_value(arguments, "--model")?;
    let connect_ip = option_value(arguments, "--connect-ip")?
        .map(str::parse)
        .transpose()
        .context("parse --connect-ip")?;
    let selected = selected_model
        .map(|model| {
            target_for_model(model).context("--model is not in the compiled NEAR target allowlist")
        })
        .transpose()?;
    let targets = selected.map_or_else(|| TARGETS.to_vec(), |target| vec![target]);
    for target in targets {
        let tally = verifier
            .preflight(target, connect_ip)
            .await
            .with_context(|| {
                format!(
                    "verify NEAR gateway {GATEWAY_HOST} and {} replicas{}",
                    target.model,
                    connect_ip.map_or_else(String::new, |ip| format!(" via {ip}"))
                )
            })?;
        if tally.verified < tally.listed {
            report_partial(target.model, connect_ip, tally);
        } else {
            report_complete(target.model, connect_ip, tally);
        }
    }
    Ok(())
}

fn report_partial(model: &str, connect_ip: Option<std::net::IpAddr>, tally: ReplicaTally) {
    warn!(
        model,
        gateway = GATEWAY_HOST,
        ?connect_ip,
        verified = tally.verified,
        listed = tally.listed,
        "NEAR model key verified with partial approval"
    );
}

fn report_complete(model: &str, connect_ip: Option<std::net::IpAddr>, tally: ReplicaTally) {
    info!(
        model,
        gateway = GATEWAY_HOST,
        ?connect_ip,
        verified = tally.verified,
        listed = tally.listed,
        "NEAR gateway and every model replica verified"
    );
}

async fn serve(verifier: NearVerifier) -> Result<()> {
    let address: SocketAddr = BIND_ADDR.parse().context("parse NEAR proxy bind address")?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .context("bind NEAR verification proxy")?;
    listening();
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/models", get(models))
        .fallback(any(proxy))
        .with_state(verifier);
    axum::serve(listener, app)
        .await
        .context("serve NEAR verification proxy")
}

fn listening() {
    info!(bind_addr = BIND_ADDR, "NEAR verification proxy listening");
}

async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn models() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "object": "list",
        "data": TARGETS.map(|target| serde_json::json!({
            "id": target.model,
            "object": "model",
            "owned_by": "near",
        })),
    }))
}

async fn proxy(State(verifier): State<NearVerifier>, request: Request<Body>) -> Response<Body> {
    verifier.forward(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_capability_catalog_lists_every_closed_target() {
        let Json(catalog) = models().await;
        let expected = TARGETS
            .map(|target| {
                serde_json::json!({
                    "id": target.model,
                    "object": "model",
                    "owned_by": "near",
                })
            })
            .to_vec();
        assert_eq!(catalog["data"], serde_json::Value::Array(expected));
    }
}
