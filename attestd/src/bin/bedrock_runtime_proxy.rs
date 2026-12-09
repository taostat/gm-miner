//! Fixed AWS Bedrock Runtime Chat Completions adapter.

use std::process::ExitCode;

use anyhow::{Context, Result};
use gm_miner_attestd::bedrock_runtime::{serve, BedrockRuntimeState, BEDROCK_RUNTIME_BIND_ADDR};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("info"))
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "Bedrock Runtime adapter failed");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    let state = BedrockRuntimeState::from_environment()
        .map_err(anyhow::Error::msg)
        .context("validate fixed Bedrock Runtime configuration")?;
    let listener = TcpListener::bind(BEDROCK_RUNTIME_BIND_ADDR)
        .await
        .context("bind Bedrock Runtime adapter")?;
    info!(
        bind_addr = BEDROCK_RUNTIME_BIND_ADDR,
        "Bedrock Runtime adapter listening"
    );
    serve(listener, state)
        .await
        .map_err(anyhow::Error::msg)
        .context("serve Bedrock Runtime adapter")
}
