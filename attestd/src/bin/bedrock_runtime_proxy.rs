//! Fixed AWS Bedrock Runtime Chat Completions adapter.

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use gm_bedrock_verify::BedrockVerifier;
use gm_miner_attestd::bedrock_runtime::{serve, BedrockRuntimeState, BEDROCK_RUNTIME_BIND_ADDR};
use gm_miner_attestd::bedrock_runtime_verify::{
    run_periodic_verification, BedrockVerificationSettings, FatalVerificationReason,
};
use tokio::{net::TcpListener, sync::mpsc};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("info"))
        .init();
    match run().await {
        Ok(code) => code,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "Bedrock Runtime adapter failed");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode> {
    let settings = BedrockVerificationSettings::from_env()
        .context("validate Bedrock Runtime verification settings")?;
    let state = BedrockRuntimeState::from_environment()
        .map_err(anyhow::Error::msg)
        .context("validate fixed Bedrock Runtime configuration")?;
    let verifier = Arc::new(BedrockVerifier::new().context("build Bedrock verifier")?);
    let listener = TcpListener::bind(BEDROCK_RUNTIME_BIND_ADDR)
        .await
        .context("bind Bedrock Runtime adapter")?;
    info!(
        bind_addr = BEDROCK_RUNTIME_BIND_ADDR,
        "Bedrock Runtime adapter listening"
    );
    let (fatal_tx, mut fatal_rx) = mpsc::unbounded_channel();
    let verification_state = state.clone();
    let mut verification_task = tokio::spawn(async move {
        run_periodic_verification(verification_state, verifier, settings, fatal_tx).await;
    });
    let server = serve(listener, state);
    tokio::pin!(server);
    tokio::select! {
        reason = fatal_rx.recv() => {
            let reason = reason.unwrap_or(FatalVerificationReason::SupervisorStopped);
            tracing::error!(reason = reason.message(), "Bedrock Runtime verification is fatal");
            verification_task.abort();
            Ok(ExitCode::FAILURE)
        }
        result = &mut server => {
            verification_task.abort();
            result.map_err(anyhow::Error::msg)
                .context("serve Bedrock Runtime adapter")?;
            Ok(ExitCode::SUCCESS)
        }
        result = &mut verification_task => {
            match result {
                Ok(()) => anyhow::bail!("Bedrock Runtime verification supervisor stopped"),
                Err(_) => anyhow::bail!("Bedrock Runtime verification supervisor failed"),
            }
        }
    }
}
