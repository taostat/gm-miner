use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response};
use axum::routing::{any, get};
use axum::Router;
use gm_miner_attestd::kubetee_verify::{
    error_response, is_served_model, KubeteeVerifier, BIND_ADDR, HOST_NAME,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "KubeTEE verification proxy failed");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("install rustls ring provider"))?;
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let mode = mode(arguments.iter().map(String::as_str))?;
    let verifier = Arc::new(build_on_blocking_thread(KubeteeVerifier::new).await?);
    if mode == Mode::VerifyOnce {
        return verify_once(&verifier).await;
    }
    let address: SocketAddr = BIND_ADDR
        .parse()
        .context("parse KubeTEE proxy bind address")?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .context("bind KubeTEE verification proxy")?;
    let app = Router::new()
        .route("/v1/models", get(models))
        .fallback(any(proxy))
        .with_state(verifier);
    info!(
        bind_addr = BIND_ADDR,
        "KubeTEE verification proxy listening"
    );
    axum::serve(listener, app)
        .await
        .context("serve KubeTEE verification proxy")
}

async fn build_on_blocking_thread<T: Send + 'static>(
    build: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(build)
        .await
        .context("join KubeTEE verifier initialization")?
}

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Serve,
    VerifyOnce,
}

fn mode<'a>(arguments: impl IntoIterator<Item = &'a str>) -> Result<Mode> {
    let mut args = arguments.into_iter();
    let mut verify_once = false;
    let mut model = None;
    while let Some(arg) = args.next() {
        if arg == "--verify-once" {
            ensure!(!verify_once, "duplicate --verify-once");
            verify_once = true;
            continue;
        }
        let id = if arg == "--model" {
            args.next().context("--model requires a value")?
        } else {
            arg.strip_prefix("--model=")
                .context("expected --verify-once [--model ID]")?
        };
        ensure!(model.is_none(), "duplicate --model");
        model = Some(id);
    }
    if let Some(id) = model {
        ensure!(verify_once, "--model requires --verify-once");
        ensure!(
            is_served_model(id),
            "--model is not in the compiled KubeTEE target allowlist"
        );
    }
    Ok(if verify_once {
        Mode::VerifyOnce
    } else {
        Mode::Serve
    })
}

/// Attest `llm.kubetee.ai` once, sending no inference. The quote is per
/// host, not per model, so `--model` only checks the id is a compiled target.
async fn verify_once(verifier: &KubeteeVerifier) -> Result<()> {
    let attested = verifier
        .preflight()
        .await
        .with_context(|| format!("verify KubeTEE endpoint {HOST_NAME}"))?;
    info!(
        host = HOST_NAME,
        peer = %attested.peer,
        pod = attested.pod,
        "KubeTEE endpoint attestation verified"
    );
    Ok(())
}

async fn models(
    State(verifier): State<Arc<KubeteeVerifier>>,
    request: Request<Body>,
) -> Response<Body> {
    verifier
        .models(request)
        .await
        .unwrap_or_else(|error| error_response(&error))
}

async fn proxy(
    State(verifier): State<Arc<KubeteeVerifier>>,
    request: Request<Body>,
) -> Response<Body> {
    verifier
        .forward(request)
        .await
        .unwrap_or_else(|error| error_response(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gm_miner_attestd::kubetee_verify::{IMAGE_MODELS, TARGETS, VIDEO_MODELS};

    #[tokio::test]
    async fn verifier_initialization_runs_off_the_async_thread() {
        let reactor = std::thread::current().id();
        let result = build_on_blocking_thread(move || -> Result<()> {
            ensure!(std::thread::current().id() != reactor, "on async thread");
            anyhow::bail!("off async thread")
        })
        .await;
        assert!(matches!(
            result,
            Err(error) if error.to_string().contains("off async thread")
        ));
    }

    #[test]
    fn preflight_checks_both_model_spellings() {
        assert!(matches!(mode([]), Ok(Mode::Serve)));
        assert!(matches!(mode(["--verify-once"]), Ok(Mode::VerifyOnce)));
        for id in TARGETS.into_iter().chain(IMAGE_MODELS).chain(VIDEO_MODELS) {
            assert!(matches!(
                mode(["--verify-once", "--model", id]),
                Ok(Mode::VerifyOnce)
            ));
            let option = format!("--model={id}");
            assert!(matches!(
                mode([option.as_str(), "--verify-once"]),
                Ok(Mode::VerifyOnce)
            ));
        }
        assert!(mode(["--verify-once", "--model", "retired"]).is_err());
        assert!(mode(["--verify-once", "--model=retired"]).is_err());
    }

    #[test]
    fn preflight_never_ignores_a_model_argument() {
        for args in [
            &[
                "--verify-once",
                "--model",
                TARGETS[0],
                "--model",
                VIDEO_MODELS[0],
            ][..],
            &["--verify-once", "--model", TARGETS[0], "--model=retired"],
            &["--verify-once", "--model"],
            &["--verify-once", "--model="],
            &["--verify-once", "--models", "retired"],
            &["--verify-once", "--verify-once"],
            &["--model", TARGETS[0]],
        ] {
            assert!(mode(args.iter().copied()).is_err(), "{args:?}");
        }
    }
}
