//! Fixed AWS Bedrock Runtime Chat Completions adapter.

use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use std::{future::Future, process::ExitCode};

use anyhow::{Context, Result};
use gm_bedrock_verify::BedrockVerifier;
use gm_miner_attestd::bedrock_runtime::{serve, BedrockRuntimeState, BEDROCK_RUNTIME_BIND_ADDR};
use gm_miner_attestd::bedrock_runtime_verify::{
    run_periodic_verification, BedrockVerificationSettings, FatalVerificationReason,
};
use tokio::{net::TcpListener, runtime::Builder, sync::mpsc, task::JoinHandle};
use tracing::info;
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("info"))
        .init();
    match run_with_runtime(run()) {
        Ok(code) => code,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "Bedrock Runtime adapter failed");
            ExitCode::FAILURE
        }
    }
}

fn run_with_runtime(future: impl Future<Output = Result<ExitCode>>) -> Result<ExitCode> {
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build Bedrock Runtime Tokio runtime")?;
    let result = runtime.block_on(future);
    runtime.shutdown_background();
    result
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
    let (fatal_tx, fatal_rx) = tokio::sync::mpsc::unbounded_channel();
    let verification_state = state.clone();
    let verification_task = tokio::spawn(async move {
        run_periodic_verification(verification_state, verifier, settings, fatal_tx).await;
    });
    supervise(serve(listener, state), verification_task, fatal_rx).await
}

/// Whether a verification failure stops the adapter.
///
/// A region that never passed its first sweep has served nothing: its gate
/// stays closed, so its requests are refused while the rest of the miner keeps
/// serving. Any failure after a region passed stops the adapter, which stops
/// the container.
const fn stops_adapter(reason: FatalVerificationReason) -> bool {
    !matches!(reason, FatalVerificationReason::AdmissionDefinitive)
}

async fn supervise<S, E>(
    server: S,
    mut verification_task: JoinHandle<()>,
    mut fatal_rx: mpsc::UnboundedReceiver<FatalVerificationReason>,
) -> Result<ExitCode>
where
    S: Future<Output = Result<(), E>>,
    E: std::fmt::Display + std::fmt::Debug + Send + Sync + 'static,
{
    tokio::pin!(server);
    loop {
        tokio::select! {
            reason = fatal_rx.recv() => {
                let reason = reason.unwrap_or(FatalVerificationReason::SupervisorStopped);
                if !stops_adapter(reason) {
                    tracing::error!(
                        reason = reason.message(),
                        "Bedrock Runtime region failed admission; its requests stay refused"
                    );
                    continue;
                }
                tracing::error!(reason = reason.message(), "Bedrock Runtime verification is fatal");
                verification_task.abort();
                return Ok(ExitCode::FAILURE);
            }
            result = &mut server => {
                verification_task.abort();
                result.map_err(anyhow::Error::msg).context("serve Bedrock Runtime adapter")?;
                return Ok(ExitCode::SUCCESS);
            }
            result = &mut verification_task => {
                match result {
                    Ok(()) => anyhow::bail!("Bedrock Runtime verification supervisor stopped"),
                    Err(_) => anyhow::bail!("Bedrock Runtime verification supervisor failed"),
                }
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests fail hard on unexpected results")]
mod tests {
    use std::{sync::mpsc, thread};

    use super::*;

    fn pending_verification() -> JoinHandle<()> {
        tokio::spawn(std::future::pending())
    }

    #[tokio::test]
    async fn a_region_refused_at_admission_keeps_the_adapter_serving() {
        let (fatal_tx, fatal_rx) = tokio::sync::mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = async move {
            let _ = stop_rx.await;
            Ok::<(), &'static str>(())
        };
        let supervisor = tokio::spawn(supervise(server, pending_verification(), fatal_rx));
        fatal_tx
            .send(FatalVerificationReason::AdmissionDefinitive)
            .expect("send admission failure");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !supervisor.is_finished(),
            "admission failure stopped the adapter"
        );
        let _ = stop_tx.send(());
        let code = supervisor.await.expect("supervisor").expect("clean stop");
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[tokio::test]
    async fn a_failure_after_admission_stops_the_adapter() {
        for reason in [
            FatalVerificationReason::FastDefinitive,
            FatalVerificationReason::FullDefinitive,
            FatalVerificationReason::FastStale,
            FatalVerificationReason::FullStale,
            FatalVerificationReason::SupervisorStopped,
        ] {
            let (fatal_tx, fatal_rx) = tokio::sync::mpsc::unbounded_channel();
            let server = std::future::pending::<Result<(), &'static str>>();
            let supervisor = tokio::spawn(supervise(server, pending_verification(), fatal_rx));
            fatal_tx
                .send(FatalVerificationReason::AdmissionDefinitive)
                .expect("send admission failure");
            fatal_tx.send(reason).expect("send later failure");
            let code = tokio::time::timeout(Duration::from_secs(5), supervisor)
                .await
                .expect("adapter stops")
                .expect("supervisor")
                .expect("exit code");
            assert_eq!(code, ExitCode::FAILURE, "{reason:?}");
        }
    }

    #[test]
    fn runtime_exit_does_not_wait_for_blocking_tasks() {
        let (release_tx, release_rx) = mpsc::channel();
        let (returned_tx, returned_rx) = mpsc::sync_channel(1);
        let runner = thread::spawn(move || {
            let result = run_with_runtime(async move {
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                });
                started_rx.await.context("wait for blocking task")?;
                Ok(ExitCode::FAILURE)
            });
            let _ = returned_tx.send(result.is_ok());
        });

        let returned_before_release = returned_rx.recv_timeout(Duration::from_millis(250));
        let _ = release_tx.send(());
        assert!(runner.join().is_ok(), "runtime runner thread panicked");
        assert!(
            returned_before_release.is_ok_and(|returned| returned),
            "runtime returned only after its blocking task was released"
        );
    }
}
