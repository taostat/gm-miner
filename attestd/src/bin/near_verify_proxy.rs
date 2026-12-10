use std::net::SocketAddr;
use std::process::ExitCode;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::routing::{any, get};
use axum::{Json, Router};
use gm_miner_attestd::near_verify::{NearVerifier, GATEWAY_HOST, TARGETS};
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
    let verifier = NearVerifier::new()?;
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.iter().any(|argument| argument == "--verify-once") {
        let selected_model = option_value(&arguments, "--model")?;
        let connect_ip = option_value(&arguments, "--connect-ip")?
            .map(str::parse)
            .transpose()
            .context("parse --connect-ip")?;
        if selected_model.is_some_and(|model| !TARGETS.iter().any(|target| target.model == model)) {
            anyhow::bail!("--model is not in the compiled NEAR target allowlist");
        }
        for target in TARGETS
            .into_iter()
            .filter(|target| selected_model.is_none_or(|model| target.model == model))
        {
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
                warn!(
                    model = target.model,
                    gateway = GATEWAY_HOST,
                    connect_ip = ?connect_ip,
                    verified = tally.verified,
                    listed = tally.listed,
                    "NEAR model key verified with partial approval: replicas presenting other keys failed"
                );
            } else {
                info!(
                    model = target.model,
                    gateway = GATEWAY_HOST,
                    connect_ip = ?connect_ip,
                    verified = tally.verified,
                    listed = tally.listed,
                    "NEAR gateway and every model replica verified"
                );
            }
        }
        return Ok(());
    }

    let address: SocketAddr = BIND_ADDR.parse().context("parse NEAR proxy bind address")?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .context("bind NEAR verification proxy")?;
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/models", get(models))
        .fallback(any(proxy))
        .with_state(verifier);
    info!(bind_addr = BIND_ADDR, "NEAR verification proxy listening");
    axum::serve(listener, app)
        .await
        .context("serve NEAR verification proxy")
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
