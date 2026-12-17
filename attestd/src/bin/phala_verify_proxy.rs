use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::routing::{any, get};
use axum::{Json, Router};
use gm_miner_attestd::phala_proxy::link::{Clock, SystemClock};
use gm_miner_attestd::phala_proxy::{LiveGateway, PhalaProxy, BIND_ADDR};
use gm_miner_attestd::phala_verify::models;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(error = %format!("{error:#}"), "Redpill verification proxy failed");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("install rustls ring provider"))?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let gateway = LiveGateway::new(Arc::clone(&clock))?;
    let address: SocketAddr = BIND_ADDR.parse().context("parse bind address")?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .context("bind Redpill verification proxy")?;
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/v1/models", get(list_models))
        .fallback(any(forward))
        .with_state(Arc::new(PhalaProxy::new(gateway, clock)));
    info!(
        bind_addr = BIND_ADDR,
        "Redpill verification proxy listening"
    );
    axum::serve(listener, app)
        .await
        .context("serve Redpill verification proxy")
}

async fn health() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn list_models() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "object": "list",
        "data": models().map(|model| serde_json::json!({
            "id": model,
            "object": "model",
            "owned_by": "redpill",
        })),
    }))
}

async fn forward(
    State(proxy): State<Arc<PhalaProxy<LiveGateway>>>,
    request: Request<Body>,
) -> Response<Body> {
    proxy.forward(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_local_catalogue_is_the_verifier_model_list() {
        let Json(catalogue) = list_models().await;
        let expected = models()
            .map(|id| serde_json::json!({"id": id, "object": "model", "owned_by": "redpill"}));
        assert_eq!(catalogue["data"], serde_json::json!(expected));
    }
}
