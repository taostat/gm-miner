//! One live run of the Redpill verification proxy against `api.redpill.ai`,
//! Intel collateral, NVIDIA NRAS and the app contracts' public RPCs. It sends
//! a completion and a stream of at most 8 tokens for each model, waits out
//! one allow-list TTL and sends one more.
//!
//! `REDPILL_API_KEY=… cargo test -p gm-miner-attestd --test phala_live -- --ignored --nocapture`

#![expect(clippy::print_stdout, reason = "the live run reports what it observed")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{ensure, Context as _, Result};
use axum::body::Body;
use axum::http::header::AUTHORIZATION;
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use gm_miner_attestd::phala_proxy::link::{Clock, SystemClock};
use gm_miner_attestd::phala_proxy::{LiveGateway, PhalaProxy, CHAT_COMPLETIONS, SELECTOR_HEADER};
use gm_miner_attestd::phala_verify::gateway::GATEWAY_TTL;
use gm_miner_attestd::phala_verify::models;
use http_body_util::BodyExt as _;
use serde_json::{json, Value};

/// The proxy's log lines, also echoed to stdout.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        std::io::stdout().write_all(bytes)?;
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("log buffer poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush()
    }
}

impl Logs {
    /// The lines logged since byte `from` of the buffer.
    fn since(&self, from: usize) -> String {
        let buffer = self
            .0
            .lock()
            .map(|buffer| buffer.clone())
            .unwrap_or_default();
        String::from_utf8_lossy(buffer.get(from..).unwrap_or_default()).into_owned()
    }

    fn len(&self) -> usize {
        self.0.lock().map(|buffer| buffer.len()).unwrap_or_default()
    }
}

/// The `usage.cost` a completion body or a stream's usage frame reports.
fn cost(body: &str, stream: bool) -> Result<f64> {
    let usage = if stream {
        body.lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter(|data| *data != "[DONE]")
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .find(|chunk| chunk["usage"].is_object())
            .context("stream released no usage")?["usage"]
            .clone()
    } else {
        serde_json::from_str::<Value>(body)?["usage"].clone()
    };
    usage["cost"]
        .as_f64()
        .with_context(|| format!("supplier reported no numeric usage.cost: {usage}"))
}

fn chat(key: &str, model: &str, stream: bool) -> Result<Request<Body>> {
    let body = json!({
        "model": model,
        "messages": [{"role": "user", "content": "Reply with the single word OK."}],
        "max_tokens": 8,
        "stream": stream,
    });
    Ok(Request::post(CHAT_COMPLETIONS)
        .header(SELECTOR_HEADER, model)
        .header(AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::from(body.to_string()))?)
}

/// A stream read like a slow client: its first frame, then the rest after
/// `pause`, so its receipt is fetched only then.
async fn stream_slowly(
    proxy: &PhalaProxy<LiveGateway>,
    key: &str,
    model: &str,
    pause: Duration,
) -> Result<f64> {
    let response = proxy.forward(chat(key, model, true)?).await;
    ensure!(response.status() == StatusCode::OK, "{}", response.status());
    let mut frames = response.into_body().into_data_stream();
    let mut body = Vec::new();
    if let Some(frame) = frames.next().await {
        body.extend_from_slice(&frame.map_err(|error| anyhow::anyhow!("{error}"))?);
    }
    tokio::time::sleep(pause).await;
    while let Some(frame) = frames.next().await {
        body.extend_from_slice(&frame.map_err(|error| anyhow::anyhow!("stream aborted: {error}"))?);
    }
    let body = String::from_utf8(body)?;
    ensure!(body.ends_with("data: [DONE]\n\n"), "stream without [DONE]");
    cost(&body, true)
}

async fn complete(
    proxy: &PhalaProxy<LiveGateway>,
    key: &str,
    model: &str,
    stream: bool,
) -> Result<f64> {
    let response = proxy.forward(chat(key, model, stream)?).await;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|error| anyhow::anyhow!("stream aborted: {error}"))?
        .to_bytes();
    let body = String::from_utf8(body.to_vec())?;
    ensure!(status == StatusCode::OK, "{status}: {body}");
    if stream {
        ensure!(body.ends_with("data: [DONE]\n\n"), "stream without [DONE]");
    }
    cost(&body, stream)
}

#[tokio::test]
#[ignore = "live: spends a fraction of a cent on Redpill and needs REDPILL_API_KEY"]
async fn the_proxy_verifies_every_model_live() -> Result<()> {
    let key = std::env::var("REDPILL_API_KEY").context("set REDPILL_API_KEY")?;
    let logs = Logs::default();
    let writer = logs.clone();
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a rustls crypto provider is already installed"))?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let proxy = PhalaProxy::new(LiveGateway::new(Arc::clone(&clock))?, clock);
    let mut spend = 0.0;
    let mut failures = Vec::new();
    let mut run = |model: &str, stream: bool, result: Result<f64>| match result {
        Ok(cost) => {
            println!("PASS {model} stream={stream} cost={cost}");
            spend += cost;
        }
        Err(error) => {
            println!("FAIL {model} stream={stream}: {error:#}");
            failures.push(format!("{model} stream={stream}"));
        }
    };
    for model in models() {
        for stream in [false, true] {
            run(model, stream, complete(&proxy, &key, model, stream).await);
        }
    }
    let glm = models()[0];
    let pause = Duration::from_secs(GATEWAY_TTL + 2);
    println!(
        "reading a {glm} stream slowly: {}s between frames",
        pause.as_secs()
    );
    let mark = logs.len();
    run(glm, true, stream_slowly(&proxy, &key, glm, pause).await);
    let after = logs.since(mark);
    if after.contains("re-attested on the same connection") {
        println!("  the lapsed connection was re-attested in place before its receipt");
    } else {
        println!("FAIL {glm} after TTL: the receipt was not fetched under a re-attestation");
        failures.push(format!("{glm} re-attest"));
    }
    if after.contains("session allow-list answer refreshed") {
        println!("  the cached session's allow-list answer was refreshed in place");
    } else if after.contains("model session verified") {
        println!("  Redpill named a new or expired session, which was verified afresh");
    } else {
        println!("FAIL {glm} after TTL: a stale allow-list answer was reused");
        failures.push(format!("{glm} refresh"));
    }
    println!("total usage.cost: {spend}");
    ensure!(failures.is_empty(), "failed: {failures:?}");
    Ok(())
}
