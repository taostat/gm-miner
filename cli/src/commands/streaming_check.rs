//! Registry-backed worker health and traffic view for `gmcli check-streaming`.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use anyhow::{bail, Context as _, Result};
use chrono::{DateTime, Utc};
use gm_bedrock_verify::find_chat_sse_frame as find_sse_frame;
use gm_miner_cli::{
    bedrock_bindings::{fetch_runtime_model_bindings, BedrockRuntimeModelBinding},
    client::{build_data_plane_probe_client, RegistryClient, ME_PATH},
    config::{Config, ProviderKeys},
    deploy::{fetch_all_versions, is_sha256_hex, normalize_hash, ImageVersion},
    table,
    types::{MinerStatus, ProductOfferStatus, Provider, WorkerEntry, WorkerListResponse},
    workers::{endpoint_serves_cvm, worker_detail_lines},
};
use reqwest::{header::DATE, Client, Request, Response, StatusCode, Url};
use serde_json::Value;

use crate::commands::status_error;

pub(crate) const ADMISSION_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub(crate) const ADMISSION_POLL_TIMEOUT: Duration = Duration::from_secs(180);

const OFFER_HEADERS: [&str; 4] = ["PROVIDER", "MODEL", "ON WORKER", "ELIGIBLE"];
const GATEWAY_TRAFFIC_HEADERS: [&str; 6] = [
    "PROVIDER",
    "MODEL",
    "TTFT (ms)",
    "TPS",
    "SUCCESS (%)",
    "REQUESTS",
];
const AMAZON_PROVIDER: &str = "amazon";
const AMAZON_PROBE_MODEL: &str = "ergo-1.0";
const AMAZON_RUNTIME_PATH: &str = "/v1/chat/completions";
const AMAZON_EXECUTION_POLICY: &str = "exact-canonical-no-replay-v1";
const AMAZON_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const AMAZON_MAX_FRAME_BYTES: usize = 1024 * 1024;
const AMAZON_MIN_CONTENT_CHUNKS: usize = 4;
const AMAZON_DISTINCT_BUCKET: Duration = Duration::from_millis(150);
const AMAZON_MIN_STREAM_SPAN: Duration = Duration::from_millis(750);
const AMAZON_BUFFERED_BURST: Duration = Duration::from_millis(250);
const AMAZON_BUFFERED_FIRST_WAIT: Duration = Duration::from_secs(1);
const AMAZON_BUFFERED_RATIO: f64 = 0.20;
const AMAZON_STREAMING_RATIO: f64 = 0.35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamingVerdict {
    Streaming,
    Buffered,
    Inconclusive,
}

/// Show the registry's most recent checks and gateway measurements.
pub(crate) async fn cmd_check_streaming(cfg: Config) -> Result<()> {
    let mut client = RegistryClient::new(cfg);
    for line in check_streaming_lines(&mut client).await? {
        println!("{line}");
    }
    Ok(())
}

/// Snapshot all current worker attestation timestamps before registration.
/// `None` means the list could not be read, so its baseline is unknown.
pub(crate) async fn worker_attestation_snapshot(
    client: &mut RegistryClient,
    hotkey: &str,
) -> Option<HashMap<String, Option<String>>> {
    let workers = fetch_worker_list(client, hotkey).await.ok()?.workers;
    Some(
        workers
            .into_iter()
            .map(|worker| (worker.worker_id, worker.last_attestation_at))
            .collect(),
    )
}

/// Resolve the pre-registration baseline using the ID returned by registration.
/// A successfully-read snapshot with no matching worker is a known empty
/// baseline; if the snapshot failed, the first successful poll records its
/// timestamp as the baseline and waits for a later attestation.
pub(crate) fn admission_baseline_for_registered_worker(
    snapshot: Option<&HashMap<String, Option<String>>>,
    registered_worker_id: &str,
) -> AdmissionBaseline {
    match snapshot {
        Some(snapshot) => {
            AdmissionBaseline::Known(snapshot.get(registered_worker_id).cloned().flatten())
        }
        None => AdmissionBaseline::ObserveFirst,
    }
}

/// Wait for the registry's admission check after a successful deployment.
/// Results are printed for the operator and never propagated to deployment.
pub(crate) async fn deploy_registry_advisory(
    client: &mut RegistryClient,
    cfg: &Config,
    hotkey: Option<&str>,
    worker_id: &str,
    baseline: AdmissionBaseline,
) {
    println!("\nWaiting for the registry to check the new worker ...");
    let Some(hotkey) = hotkey else {
        println!("  Could not resolve the miner hotkey; run `gmcli check-streaming` later.");
        return;
    };

    let outcome = poll_worker_admission(
        client,
        hotkey,
        worker_id,
        &baseline,
        ADMISSION_POLL_INTERVAL,
        ADMISSION_POLL_TIMEOUT,
    )
    .await;
    println!(
        "  {}",
        admission_outcome_line(worker_id, &outcome, ADMISSION_POLL_TIMEOUT)
    );

    let AdmissionPollOutcome::Checked(worker, consecutive_ok_required) = outcome else {
        return;
    };
    let miner = match fetch_miner_status(client).await {
        Ok(miner) => miner,
        Err(error) => {
            println!("  Could not read current offers: {error:#}");
            return;
        }
    };
    for line in missing_provider_key_lines(&miner.products, cfg.provider_keys.as_ref()) {
        println!("{line}");
    }
    let versions = fetch_all_versions(&client.config.api_url()).await.ok();
    for line in worker_view_lines(
        &worker,
        &miner.products,
        versions.as_deref(),
        consecutive_ok_required,
        Utc::now(),
    ) {
        println!("{line}");
    }
}

async fn check_streaming_lines(client: &mut RegistryClient) -> Result<Vec<String>> {
    let miner = fetch_miner_status(client).await?;
    let hotkey = miner.hotkey.clone();
    let mut workers = fetch_worker_list(client, &hotkey).await?;
    workers.workers.sort_by(|left, right| {
        (
            left.created_at.as_deref().unwrap_or(""),
            left.worker_id.as_str(),
        )
            .cmp(&(
                right.created_at.as_deref().unwrap_or(""),
                right.worker_id.as_str(),
            ))
    });
    if workers.workers.is_empty() {
        return Ok(vec![format!(
            "The registry lists no live worker for {} on {}; run `gmcli deploy`. Nothing was checked.",
            hotkey,
            client.config.resolved_network()
        )]);
    }

    let mut lines =
        missing_provider_key_lines(&miner.products, client.config.provider_keys.as_ref());
    let versions = fetch_all_versions(&client.config.api_url()).await.ok();
    let now = Utc::now();
    for worker in &workers.workers {
        lines.extend(worker_view_lines(
            worker,
            &miner.products,
            versions.as_deref(),
            workers.consecutive_ok_required,
            now,
        ));
    }
    lines.push(String::new());
    lines.push(amazon_runtime_streaming_line(client, &workers.workers, versions.as_deref()).await);
    lines.push(
        "These are the registry's latest checks (refreshed about every 10 minutes and after deploy, worker add, or product declaration).".to_owned(),
    );
    Ok(lines)
}

async fn fetch_miner_status(client: &mut RegistryClient) -> Result<MinerStatus> {
    crate::commands::get_me_json(client, ME_PATH).await
}

async fn fetch_worker_list(
    client: &mut RegistryClient,
    hotkey: &str,
) -> Result<WorkerListResponse> {
    let path = format!("/miners/{hotkey}/workers");
    let response = client
        .get(&path)
        .await
        .with_context(|| format!("GET {path}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(response_error(&path, status, response).await);
    }
    response
        .json::<WorkerListResponse>()
        .await
        .context("parse worker list response")
}

async fn response_error(operation: &str, status: StatusCode, response: Response) -> anyhow::Error {
    let body = response.text().await.unwrap_or_default();
    status_error(operation, status, &body)
}

fn worker_view_lines(
    worker: &WorkerEntry,
    offers: &[ProductOfferStatus],
    versions: Option<&[ImageVersion]>,
    consecutive_ok_required: u32,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut lines = worker_detail_lines(worker, versions, consecutive_ok_required, now);
    lines.push(last_successful_attestation_line(
        worker.last_attestation_at.as_deref(),
        now,
    ));
    lines.push("  Offers:".to_owned());
    lines.extend(render_offer_table(worker, offers));
    lines.extend(offer_detail_lines(worker, offers));
    lines.extend(render_gateway_traffic(worker));
    lines
}

fn render_offer_table(worker: &WorkerEntry, offers: &[ProductOfferStatus]) -> Vec<String> {
    let rows = offers
        .iter()
        .filter(|offer| offer.is_offered)
        .map(|offer| {
            vec![
                offer.provider.clone(),
                offer.model.clone(),
                yes_no(worker_serves_offer(worker, offer)),
                yes_no(offer.is_eligible),
            ]
        })
        .collect::<Vec<_>>();
    table::render(&OFFER_HEADERS, &rows)
}

fn render_gateway_traffic(worker: &WorkerEntry) -> Vec<String> {
    if worker.metrics.is_empty() {
        return vec!["  Gateway traffic: none recorded for this worker yet".to_owned()];
    }
    let rows = worker
        .metrics
        .iter()
        .map(|metric| {
            vec![
                metric.provider.as_deref().unwrap_or("-").to_owned(),
                metric.model.as_deref().unwrap_or("-").to_owned(),
                format_ttft(metric.ttft_ewma_ms),
                format_tps(metric.tps_ewma),
                format_success_rate(metric.success_rate),
                metric
                    .requests_total
                    .map_or_else(|| "-".to_owned(), |count| count.to_string()),
            ]
        })
        .collect::<Vec<_>>();
    let mut lines = vec!["  Gateway traffic:".to_owned()];
    lines.extend(table::render(&GATEWAY_TRAFFIC_HEADERS, &rows));
    lines
}

fn offer_detail_lines(worker: &WorkerEntry, offers: &[ProductOfferStatus]) -> Vec<String> {
    offers
        .iter()
        .filter(|offer| offer.is_offered)
        .filter_map(|offer| {
            if !offer.is_eligible {
                let reason = offer.ineligible_reason.as_deref().unwrap_or("not eligible");
                return Some(match offer.ineligible_hint.as_deref() {
                    Some(hint) => {
                        format!("  {}/{}: {reason} — {hint}", offer.provider, offer.model)
                    }
                    None => format!("  {}/{}: {reason}", offer.provider, offer.model),
                });
            }
            (!worker_serves_offer(worker, offer)).then(|| {
                format!(
                    "  {}/{}: not served by this worker",
                    offer.provider, offer.model
                )
            })
        })
        .collect()
}

fn worker_serves_offer(worker: &WorkerEntry, offer: &ProductOfferStatus) -> bool {
    let model_ids = offer_model_ids(offer);
    worker
        .supported_models
        .get(&offer.provider)
        .is_some_and(|models| {
            model_ids
                .iter()
                .any(|model| models.iter().any(|known| known == model))
        })
        || worker
            .provider_slot_status
            .get(&offer.provider)
            .is_some_and(|slots| {
                slots.values().any(|slot| {
                    slot.status.as_deref() == Some("verified")
                        && model_ids
                            .iter()
                            .any(|model| slot.models.iter().any(|known| known == model))
                })
            })
}

fn offer_model_ids(offer: &ProductOfferStatus) -> Vec<&str> {
    let mut ids = vec![offer.model.as_str()];
    let sourcing_route = offer.provider.parse::<Provider>().is_ok_and(|provider| {
        matches!(
            provider,
            Provider::DeepInfra
                | Provider::Engy
                | Provider::Kubetee
                | Provider::Moonmath
                | Provider::Near
        )
    });
    if sourcing_route {
        if let Some(upstream_model) = offer.upstream_model.as_deref() {
            if !upstream_model.is_empty() && upstream_model != offer.model {
                ids.push(upstream_model);
            }
        }
    }
    ids
}

fn yes_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_owned()
}

fn format_ttft(value: Option<f64>) -> String {
    value.map_or_else(
        || "-".to_owned(),
        |milliseconds| {
            if milliseconds.is_finite() && milliseconds > 0.0 && milliseconds.round() == 0.0 {
                "<1".to_owned()
            } else {
                format!("{milliseconds:.0}")
            }
        },
    )
}

fn format_tps(value: Option<f64>) -> String {
    value.map_or_else(
        || "-".to_owned(),
        |tps| {
            if tps.is_finite() && tps > 0.0 && (tps * 10.0).round() == 0.0 {
                "<0.1".to_owned()
            } else {
                format!("{tps:.1}")
            }
        },
    )
}

fn format_success_rate(value: Option<f64>) -> String {
    value.map_or_else(|| "-".to_owned(), |rate| format!("{:.1}%", rate * 100.0))
}

fn last_successful_attestation_line(timestamp: Option<&str>, now: DateTime<Utc>) -> String {
    let Some(timestamp) = timestamp else {
        return "  last successful attestation: never".to_owned();
    };
    let Ok(at) = DateTime::parse_from_rfc3339(timestamp) else {
        return format!("  last successful attestation: {timestamp} (age unknown)");
    };
    let seconds = now
        .signed_duration_since(at.with_timezone(&Utc))
        .num_seconds();
    if seconds < 0 {
        format!(
            "  last successful attestation: {timestamp} (in {})",
            format_elapsed(seconds.unsigned_abs())
        )
    } else {
        format!(
            "  last successful attestation: {timestamp} ({} ago)",
            format_elapsed(seconds.unsigned_abs())
        )
    }
}

fn format_elapsed(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0..60 => (seconds, "second"),
        60..3_600 => (seconds / 60, "minute"),
        3_600..86_400 => (seconds / 3_600, "hour"),
        _ => (seconds / 86_400, "day"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

fn missing_provider_key_lines(
    offers: &[ProductOfferStatus],
    keys: Option<&ProviderKeys>,
) -> Vec<String> {
    let configured = match configured_providers(keys) {
        Ok(providers) => providers
            .into_iter()
            .map(|provider| provider.as_str().to_owned())
            .collect::<Vec<_>>(),
        Err(error) => return vec![format!("Local provider configuration is invalid: {error}")],
    };
    let mut offered = offers
        .iter()
        .filter(|offer| offer.is_offered)
        .map(|offer| offer.provider.clone())
        .collect::<Vec<_>>();
    offered.sort();
    offered.dedup();
    offered
        .into_iter()
        .filter(|provider| !configured.iter().any(|name| name == provider))
        .map(|provider| format!("  {provider}: no local provider key is configured"))
        .collect()
}

fn configured_providers(keys: Option<&ProviderKeys>) -> Result<Vec<Provider>> {
    let Some(keys) = keys else {
        return Ok(Vec::new());
    };
    keys.validate_upstreams()?;

    let mut providers = Vec::new();
    let anthropic_upstream = keys.anthropic_upstream.as_deref().unwrap_or("direct");
    if (anthropic_upstream == "direct" && non_empty(keys.anthropic.as_deref()))
        || (anthropic_upstream == "bedrock" && non_empty(keys.bedrock_api_key.as_deref()))
        || (anthropic_upstream == "foundry" && non_empty(keys.azure_foundry_api_key.as_deref()))
    {
        providers.push(Provider::Anthropic);
    }
    let openai_upstream = keys.openai_upstream.as_deref().unwrap_or("direct");
    if (openai_upstream == "direct" && non_empty(keys.openai.as_deref()))
        || (openai_upstream == "azure" && non_empty(keys.azure_openai_api_key.as_deref()))
    {
        providers.push(Provider::OpenAI);
    }
    if non_empty(keys.google.as_deref()) {
        providers.push(Provider::Gemini);
    }
    if non_empty(keys.chutes.as_deref()) {
        providers.push(Provider::Chutes);
    }
    if non_empty(keys.zai.as_deref()) {
        providers.push(Provider::Zai);
    }
    if non_empty(keys.moonshot.as_deref()) {
        providers.push(Provider::Moonshot);
    }
    if non_empty(keys.deepinfra.as_deref()) {
        providers.push(Provider::DeepInfra);
    }
    if non_empty(keys.kubetee.as_deref()) {
        providers.push(Provider::Kubetee);
    }
    if non_empty(keys.engy.as_deref()) {
        providers.push(Provider::Engy);
    }
    if non_empty(keys.moonmath.as_deref()) {
        providers.push(Provider::Moonmath);
    }
    if non_empty(keys.near.as_deref()) {
        providers.push(Provider::Near);
    }
    if non_empty(keys.bedrock_runtime_access_key_id.as_deref())
        && non_empty(keys.bedrock_runtime_secret_access_key.as_deref())
    {
        providers.push(Provider::Amazon);
    }
    Ok(providers)
}

fn non_empty(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.trim().is_empty())
}

struct AmazonRuntimeTarget {
    worker_id: String,
    endpoint: String,
    node_secret: String,
    slot: String,
}

struct AmazonStreamingProbe {
    provider: Provider,
    slot: String,
    binding_revision: u64,
    body: Value,
}

#[derive(Default)]
struct AmazonStreamObservation {
    content_offsets: Vec<Duration>,
    saw_model: bool,
    saw_done: bool,
    last_chunk_has_usage: bool,
}

async fn amazon_runtime_streaming_line(
    client: &RegistryClient,
    workers: &[WorkerEntry],
    versions: Option<&[ImageVersion]>,
) -> String {
    let target = match amazon_runtime_target(&client.config, workers, versions) {
        Ok(target) => target,
        Err(reason) => return format!("  [--] amazon: {reason}; no streaming probe sent"),
    };
    let Ok(bindings) = fetch_runtime_model_bindings(client.config.resolved_network()).await else {
        return format!(
            "  [--] amazon: fixed Bedrock Runtime model bindings are unavailable for worker {}; no streaming probe sent",
            target.worker_id
        );
    };
    let Some(binding) = select_amazon_binding(&bindings) else {
        return format!(
            "  [--] amazon: no Ergo Chat Completions binding is available for worker {}; no streaming probe sent",
            target.worker_id
        );
    };
    match run_amazon_streaming_probe(&target, binding).await {
        Ok(observation) => {
            let verdict = classify_amazon_streaming(&observation.content_offsets);
            let chunks = observation.content_offsets.len();
            let span = observation
                .content_offsets
                .last()
                .zip(observation.content_offsets.first())
                .map_or(Duration::ZERO, |(last, first)| last.saturating_sub(*first));
            let usage = "usage chunk received";
            match verdict {
                StreamingVerdict::Streaming => format!(
                    "  [ok] amazon/{} on worker {}: streaming chat completion ({} content chunks over {:.2}s; {usage})",
                    binding.model,
                    target.worker_id,
                    chunks,
                    span.as_secs_f64()
                ),
                StreamingVerdict::Buffered => format!(
                    "  [!!] amazon/{} on worker {}: response was buffered ({} content chunks in {:.2}s; {usage})",
                    binding.model,
                    target.worker_id,
                    chunks,
                    span.as_secs_f64()
                ),
                StreamingVerdict::Inconclusive => format!(
                    "  [--] amazon/{} on worker {}: streaming response completed, but timing was inconclusive ({} content chunks; {usage})",
                    binding.model, target.worker_id, chunks
                ),
            }
        }
        Err(_) => format!(
            "  [!!] amazon/{} on worker {}: streaming chat completion failed",
            binding.model, target.worker_id
        ),
    }
}

fn amazon_runtime_target(
    config: &Config,
    workers: &[WorkerEntry],
    versions: Option<&[ImageVersion]>,
) -> Result<AmazonRuntimeTarget, &'static str> {
    let local = config
        .active_network_entry()
        .ok_or("no local worker record is available")?;
    let mut reason = "no active worker has a matching local amazon=bedrock record";
    for worker in workers.iter().filter(|worker| worker.status == "active") {
        let Some(record) = local.worker_by_id(&worker.worker_id) else {
            continue;
        };
        if record
            .backends
            .as_ref()
            .and_then(|map| map.get(AMAZON_PROVIDER))
            .is_some_and(|backend| backend == "bedrock")
        {
            match amazon_target_for_worker(worker, record, versions) {
                Ok(target) => return Ok(target),
                Err(error) => reason = error,
            }
        }
    }
    Err(reason)
}

fn amazon_target_for_worker(
    worker: &WorkerEntry,
    record: &gm_miner_cli::config::WorkerRecord,
    versions: Option<&[ImageVersion]>,
) -> Result<AmazonRuntimeTarget, &'static str> {
    if !endpoint_serves_cvm(&worker.endpoint, &record.app_id) {
        return Err("the registry endpoint does not match the locally tracked CVM");
    }
    if record.node_secret.trim().is_empty() {
        return Err("the local worker record has no node secret");
    }
    if !image_has_runtime_feature(worker, versions) {
        return Err(
            "the worker image is not verified as supported with the Bedrock Runtime feature",
        );
    }
    let slots = record
        .provider_slots
        .as_ref()
        .and_then(|slots| slots.get(AMAZON_PROVIDER))
        .ok_or("the local worker record has no Amazon slot")?;
    if slots.len() != 1 {
        return Err("the local worker record does not have exactly one Amazon slot");
    }
    let slot = slots[0].as_str();
    if slot.is_empty() {
        return Err("the local Amazon slot identifier is empty");
    }
    let verified = worker
        .provider_slot_status
        .get(AMAZON_PROVIDER)
        .and_then(|slots| slots.get(slot))
        .filter(|slot| slot.status.as_deref() == Some("verified"))
        .ok_or("the worker's Amazon slot is not registry-verified")?;
    if !verified
        .models
        .iter()
        .any(|model| model == AMAZON_PROBE_MODEL)
    {
        return Err("the worker's Amazon slot has no registry-verified Ergo coverage");
    }
    Ok(AmazonRuntimeTarget {
        worker_id: worker.worker_id.clone(),
        endpoint: worker.endpoint.clone(),
        node_secret: record.node_secret.clone(),
        slot: slot.to_owned(),
    })
}

fn image_has_runtime_feature(worker: &WorkerEntry, versions: Option<&[ImageVersion]>) -> bool {
    let (Some(compose_hash), Some(versions)) = (worker.image_compose_hash.as_deref(), versions)
    else {
        return false;
    };
    let compose_hash = normalize_hash(compose_hash);
    if !is_sha256_hex(&compose_hash) {
        return false;
    }
    let matching = versions
        .iter()
        .filter(|version| normalize_hash(&version.compose_hash) == compose_hash)
        .collect::<Vec<_>>();
    !matching.is_empty()
        && matching.iter().all(|version| {
            version.status == "supported"
                && version.bedrock_runtime_bindings_capable()
                && is_sha256_hex(&normalize_hash(&version.os_image_hash))
        })
}

fn select_amazon_binding(
    bindings: &[BedrockRuntimeModelBinding],
) -> Option<&BedrockRuntimeModelBinding> {
    bindings
        .iter()
        .find(|binding| binding.model == AMAZON_PROBE_MODEL)
}

fn openai_compatible_probe(
    provider: Provider,
    model: &str,
    slot: &str,
    revision: u64,
) -> AmazonStreamingProbe {
    AmazonStreamingProbe {
        provider,
        slot: slot.to_owned(),
        binding_revision: revision,
        body: serde_json::json!({
            "model": model,
            "max_tokens": 32,
            "stream": true,
            "stream_options": {"include_usage": true},
            "messages": [{"role": "user", "content": "Count from one to eight, one number per line."}],
        }),
    }
}

fn endpoint_url(endpoint: &str, path: &str) -> Result<Url> {
    let mut url = Url::parse(endpoint).context("parse worker endpoint")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        anyhow::bail!("worker endpoint is not a secure CVM origin");
    }
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn build_amazon_probe_request(
    client: &Client,
    target: &AmazonRuntimeTarget,
    probe: &AmazonStreamingProbe,
) -> Result<Request> {
    let url = endpoint_url(&target.endpoint, AMAZON_RUNTIME_PATH)?;
    client
        .post(url)
        .header("accept", "text/event-stream")
        .header("content-type", "application/json")
        .header("x-gm-provider", probe.provider.as_str())
        .header("x-gm-node-key", &target.node_secret)
        .header("x-gm-upstream-slot", &probe.slot)
        .header("x-gm-execution-policy", AMAZON_EXECUTION_POLICY)
        .header(
            "x-gm-model-binding-revision",
            probe.binding_revision.to_string(),
        )
        .json(&probe.body)
        .build()
        .context("build Amazon Bedrock Runtime probe request")
}

fn response_confirms_binding_revision(headers: &reqwest::header::HeaderMap, expected: u64) -> bool {
    let mut revisions = headers.get_all("x-gm-model-binding-revision").iter();
    let Some(revision) = revisions.next() else {
        return false;
    };
    let expected = expected.to_string();
    revision.to_str().ok() == Some(expected.as_str()) && revisions.next().is_none()
}

async fn run_amazon_streaming_probe(
    target: &AmazonRuntimeTarget,
    binding: &BedrockRuntimeModelBinding,
) -> Result<AmazonStreamObservation> {
    let client = build_data_plane_probe_client()?;
    let probe = openai_compatible_probe(
        Provider::Amazon,
        &binding.model,
        &target.slot,
        binding.revision,
    );
    let url = endpoint_url(&target.endpoint, AMAZON_RUNTIME_PATH)?;
    let request = build_amazon_probe_request(&client, target, &probe)?;
    let started = Instant::now();
    let response = client
        .execute(request)
        .await
        .with_context(|| format!("POST {url}"))?;
    if !response.status().is_success() {
        bail!("worker returned HTTP {}", response.status());
    }
    if !response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
    {
        bail!("worker did not return a streaming event response");
    }
    if !response_confirms_binding_revision(response.headers(), binding.revision) {
        bail!("worker did not confirm the selected model-binding revision");
    }
    read_amazon_stream(response, started).await
}

async fn read_amazon_stream(
    mut response: Response,
    started: Instant,
) -> Result<AmazonStreamObservation> {
    let mut observation = AmazonStreamObservation::default();
    let mut pending = Vec::new();
    let mut total_bytes = 0_usize;
    while let Some(chunk) = response.chunk().await.context("read worker SSE response")? {
        total_bytes = total_bytes.saturating_add(chunk.len());
        if total_bytes > AMAZON_MAX_RESPONSE_BYTES {
            bail!("worker SSE response exceeds the size limit");
        }
        pending.extend_from_slice(&chunk);
        while let Some((frame_end, separator_end)) = find_sse_frame(&pending) {
            observe_amazon_sse_frame(&pending[..frame_end], started.elapsed(), &mut observation)?;
            pending.drain(..separator_end);
        }
        if pending.len() > AMAZON_MAX_FRAME_BYTES {
            bail!("worker SSE frame exceeds the size limit");
        }
    }
    if !pending.is_empty() {
        bail!("worker SSE response ended mid-event");
    }
    if !observation.saw_done {
        bail!("worker SSE response ended without data: [DONE]");
    }
    if observation.content_offsets.is_empty() {
        bail!("worker SSE response had no content chunks");
    }
    Ok(observation)
}

fn observe_amazon_sse_frame(
    frame: &[u8],
    at: Duration,
    observation: &mut AmazonStreamObservation,
) -> Result<()> {
    if frame.len() > AMAZON_MAX_FRAME_BYTES {
        bail!("worker SSE frame exceeds the size limit");
    }
    let mut data = Vec::new();
    for line in frame.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(value) = line.strip_prefix(b"data:") {
            let value = value.strip_prefix(b" ").unwrap_or(value);
            if !data.is_empty() {
                data.push(b'\n');
            }
            data.extend_from_slice(value);
        }
    }
    if data.is_empty() {
        return Ok(());
    }
    if observation.saw_done {
        bail!("worker sent data after the end of the stream");
    }
    if data == b"[DONE]" {
        if !observation.saw_model {
            bail!("worker did not confirm the requested model");
        }
        if !observation.last_chunk_has_usage {
            bail!("worker did not return the requested usage");
        }
        observation.saw_done = true;
        return Ok(());
    }
    let payload: Value = serde_json::from_slice(&data).context("parse worker SSE data")?;
    if payload.get("error").is_some_and(|error| !error.is_null()) {
        bail!("worker reported a streaming error");
    }
    if let Some(model) = payload.get("model") {
        if model.as_str() != Some(AMAZON_PROBE_MODEL) {
            bail!("worker returned a different model");
        }
        observation.saw_model = true;
    }
    observation.last_chunk_has_usage =
        if let Some(usage) = payload.get("usage").filter(|value| !value.is_null()) {
            if !gm_bedrock_verify::valid_chat_usage(usage) {
                bail!("worker returned invalid token counts");
            }
            true
        } else {
            false
        };
    if payload
        .get("choices")
        .and_then(Value::as_array)
        .is_some_and(|choices| {
            choices.iter().any(|choice| {
                choice
                    .get("delta")
                    .and_then(|delta| delta.get("content"))
                    .and_then(Value::as_str)
                    .is_some_and(|content| !content.is_empty())
            })
        })
    {
        observation.content_offsets.push(at);
    }
    Ok(())
}

fn classify_amazon_streaming(offsets: &[Duration]) -> StreamingVerdict {
    if offsets.len() < AMAZON_MIN_CONTENT_CHUNKS {
        return StreamingVerdict::Inconclusive;
    }
    let (Some(first), Some(last)) = (offsets.first(), offsets.last()) else {
        return StreamingVerdict::Inconclusive;
    };
    let span = last.saturating_sub(*first);
    let total = last.as_secs_f64().max(0.001);
    let span_ratio = span.as_secs_f64() / total;
    if *first >= AMAZON_BUFFERED_FIRST_WAIT
        && span <= AMAZON_BUFFERED_BURST
        && span_ratio <= AMAZON_BUFFERED_RATIO
    {
        return StreamingVerdict::Buffered;
    }
    if distinct_amazon_arrival_buckets(offsets) >= 3
        && (span >= AMAZON_MIN_STREAM_SPAN || span_ratio >= AMAZON_STREAMING_RATIO)
    {
        return StreamingVerdict::Streaming;
    }
    StreamingVerdict::Inconclusive
}

fn distinct_amazon_arrival_buckets(offsets: &[Duration]) -> usize {
    let mut buckets = 0_usize;
    let mut last_bucket = None;
    for offset in offsets {
        if last_bucket.is_none_or(|last| offset.saturating_sub(last) >= AMAZON_DISTINCT_BUCKET) {
            buckets += 1;
            last_bucket = Some(*offset);
        }
    }
    buckets
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdmissionBaseline {
    Known(Option<String>),
    ObserveFirst,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdmissionStopCondition {
    Absent {
        worker_id: String,
    },
    Inactive {
        status: String,
        attestation_error: Option<String>,
    },
    FailedAttestation {
        attestation_error: Option<String>,
    },
    Unreachable,
    FreshAttestation,
    HeldUntil {
        timestamp: String,
    },
    KeepPolling,
}

/// Decide whether a registry snapshot ends the admission wait. This function
/// is pure so the ordering of the stop conditions stays directly testable.
fn admission_stop_condition(
    worker: Option<&WorkerEntry>,
    worker_id: &str,
    baseline: &AdmissionBaseline,
    now: DateTime<Utc>,
) -> AdmissionStopCondition {
    let Some(worker) = worker else {
        return AdmissionStopCondition::Absent {
            worker_id: worker_id.to_owned(),
        };
    };
    if matches!(worker.status.as_str(), "deregistered" | "suspended") {
        return AdmissionStopCondition::Inactive {
            status: worker.status.clone(),
            attestation_error: worker.attestation_error.clone(),
        };
    }
    if worker.status == "failed_attestation" {
        return AdmissionStopCondition::FailedAttestation {
            attestation_error: worker.attestation_error.clone(),
        };
    }
    if worker.status == "unreachable" {
        return AdmissionStopCondition::Unreachable;
    }
    let fresh_attestation = is_fresh_attestation(worker.last_attestation_at.as_deref(), baseline);
    if worker.status == "active" && fresh_attestation {
        return AdmissionStopCondition::FreshAttestation;
    }
    if let Some(timestamp) = worker.next_probe_at.as_deref() {
        let held_until = DateTime::parse_from_rfc3339(timestamp)
            .ok()
            .map(|time| time.with_timezone(&Utc));
        if held_until.is_some_and(|time| time > now + chrono::Duration::seconds(60)) {
            return AdmissionStopCondition::HeldUntil {
                timestamp: timestamp.to_owned(),
            };
        }
    }
    AdmissionStopCondition::KeepPolling
}

fn parse_rfc3339(timestamp: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(timestamp)
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn is_fresh_attestation(timestamp: Option<&str>, baseline: &AdmissionBaseline) -> bool {
    let Some(timestamp) = timestamp.and_then(parse_rfc3339) else {
        return false;
    };
    match baseline {
        AdmissionBaseline::Known(Some(previous)) => {
            parse_rfc3339(previous).is_some_and(|previous| timestamp > previous)
        }
        AdmissionBaseline::Known(None) => true,
        AdmissionBaseline::ObserveFirst => false,
    }
}

fn registry_time_from_date_header(date: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc2822(date)
        .ok()
        .map(|date| date.with_timezone(&Utc))
}

enum AdmissionPollOutcome {
    Checked(Box<WorkerEntry>, u32),
    Stopped(AdmissionStopCondition),
    TimedOut(AdmissionPollObservations),
    RegistryError(String),
}

#[derive(Default)]
struct AdmissionPollObservations {
    worker_observed: bool,
    last_observed_status: Option<String>,
    attestation: AdmissionAttestationObservation,
    observe_first_attestation_baseline: bool,
    last_poll_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum AdmissionAttestationObservation {
    #[default]
    Never,
    Present,
    Newer,
}

fn observe_attestation(
    observations: &mut AdmissionPollObservations,
    timestamp: &str,
    baseline: &AdmissionBaseline,
) {
    let observe_first = matches!(baseline, AdmissionBaseline::ObserveFirst);
    observations.observe_first_attestation_baseline |= observe_first;
    if is_fresh_attestation(Some(timestamp), baseline) {
        observations.attestation = AdmissionAttestationObservation::Newer;
    } else if observations.attestation == AdmissionAttestationObservation::Never {
        observations.attestation = AdmissionAttestationObservation::Present;
    }
}

struct PollResponse {
    status: StatusCode,
    date: Option<String>,
    response: Response,
}

async fn fetch_poll_response(client: &mut RegistryClient, path: &str) -> Result<PollResponse> {
    let response = client
        .get_with_status(path)
        .await
        .with_context(|| format!("GET {path}"))?;
    let status = response.status();
    let date = response
        .headers()
        .get(DATE)
        .and_then(|date| date.to_str().ok())
        .map(str::to_owned);
    Ok(PollResponse {
        status,
        date,
        response,
    })
}

async fn read_diagnostic_body(response: Response, deadline: tokio::time::Instant) -> String {
    tokio::time::timeout_at(deadline, response.text())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

enum PollStep {
    Continue,
    Checked(Box<WorkerEntry>, u32),
    Stopped(AdmissionStopCondition),
    TimedOut,
    RegistryError(String),
}

async fn poll_response_step(
    response: PollResponse,
    path: &str,
    worker_id: &str,
    baseline: &mut AdmissionBaseline,
    observations: &mut AdmissionPollObservations,
    deadline: tokio::time::Instant,
) -> PollStep {
    if response.status == StatusCode::UNAUTHORIZED {
        let body = read_diagnostic_body(response.response, deadline).await;
        let diagnostic = if body.trim().is_empty() {
            String::new()
        } else {
            format!(": {}", status_error(path, response.status, &body))
        };
        return PollStep::RegistryError(format!(
            "authentication expired — run `gmcli login` again{diagnostic}"
        ));
    }
    if response.status.is_server_error() {
        observations.last_poll_error = Some(format!("GET {path} returned {}", response.status));
        return PollStep::Continue;
    }
    if !response.status.is_success() {
        let body = read_diagnostic_body(response.response, deadline).await;
        return PollStep::RegistryError(status_error(path, response.status, &body).to_string());
    }
    if tokio::time::Instant::now() >= deadline {
        observations.last_poll_error = Some("request timed out".to_owned());
        return PollStep::TimedOut;
    }

    let body = match tokio::time::timeout_at(deadline, response.response.bytes()).await {
        Ok(Ok(body)) => body,
        Ok(Err(error)) => {
            observations.last_poll_error = Some(format!("read worker list response body: {error}"));
            return PollStep::Continue;
        }
        Err(_) => {
            observations.last_poll_error =
                Some("request timed out while reading worker list response body".to_owned());
            return PollStep::TimedOut;
        }
    };
    if tokio::time::Instant::now() >= deadline {
        observations.last_poll_error = Some("request timed out".to_owned());
        return PollStep::TimedOut;
    }

    let list = match serde_json::from_slice::<WorkerListResponse>(&body) {
        Ok(list) => list,
        Err(error) => {
            return PollStep::RegistryError(format!("parse worker list response: {error}"));
        }
    };
    observations.last_poll_error = None;
    let worker = list
        .workers
        .iter()
        .find(|worker| worker.worker_id == worker_id);
    if let Some(worker) = worker {
        observations.worker_observed = true;
        observations.last_observed_status = Some(worker.status.clone());
        if let Some(timestamp) = worker.last_attestation_at.as_deref() {
            observe_attestation(observations, timestamp, baseline);
        }
    }
    if matches!(baseline, AdmissionBaseline::ObserveFirst) {
        if let Some(worker) = worker {
            *baseline = AdmissionBaseline::Known(worker.last_attestation_at.clone());
        }
    }

    let now = response
        .date
        .as_deref()
        .and_then(registry_time_from_date_header)
        .unwrap_or_else(Utc::now);
    match admission_stop_condition(worker, worker_id, baseline, now) {
        AdmissionStopCondition::KeepPolling => PollStep::Continue,
        AdmissionStopCondition::FreshAttestation => worker.map_or_else(
            || {
                PollStep::Stopped(AdmissionStopCondition::Absent {
                    worker_id: worker_id.to_owned(),
                })
            },
            |worker| PollStep::Checked(Box::new(worker.clone()), list.consecutive_ok_required),
        ),
        stop => PollStep::Stopped(stop),
    }
}

async fn poll_worker_admission(
    client: &mut RegistryClient,
    hotkey: &str,
    worker_id: &str,
    baseline: &AdmissionBaseline,
    interval: Duration,
    timeout: Duration,
) -> AdmissionPollOutcome {
    let path = format!("/miners/{hotkey}/workers");
    let deadline = tokio::time::Instant::now() + timeout;
    let mut baseline = baseline.clone();
    let mut observations = AdmissionPollObservations::default();
    loop {
        if tokio::time::Instant::now() >= deadline {
            return AdmissionPollOutcome::TimedOut(observations);
        }
        let response = tokio::time::timeout_at(deadline, fetch_poll_response(client, &path)).await;
        let step = match response {
            Err(_) => {
                observations.last_poll_error = Some("request timed out".to_owned());
                return AdmissionPollOutcome::TimedOut(observations);
            }
            Ok(Err(error)) if is_transient_registry_error(&error) => {
                observations.last_poll_error = Some(format!("{error:#}"));
                PollStep::Continue
            }
            Ok(Err(error)) => return AdmissionPollOutcome::RegistryError(format!("{error:#}")),
            Ok(Ok(response)) => {
                poll_response_step(
                    response,
                    &path,
                    worker_id,
                    &mut baseline,
                    &mut observations,
                    deadline,
                )
                .await
            }
        };
        match step {
            PollStep::Continue => {}
            PollStep::Checked(worker, consecutive_ok_required) => {
                return AdmissionPollOutcome::Checked(worker, consecutive_ok_required);
            }
            PollStep::Stopped(condition) => {
                return AdmissionPollOutcome::Stopped(condition);
            }
            PollStep::TimedOut => return AdmissionPollOutcome::TimedOut(observations),
            PollStep::RegistryError(error) => {
                return AdmissionPollOutcome::RegistryError(error);
            }
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return AdmissionPollOutcome::TimedOut(observations);
        }
        tokio::time::sleep(interval.min(remaining)).await;
    }
}

fn is_transient_registry_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|request| {
                request.is_connect()
                    || request.is_timeout()
                    || request.is_request()
                    || request.is_body()
            })
    })
}

fn admission_outcome_line(
    worker_id: &str,
    outcome: &AdmissionPollOutcome,
    timeout: Duration,
) -> String {
    match outcome {
        AdmissionPollOutcome::Checked(_, _) => {
            format!("The registry checked worker {worker_id}.")
        }
        AdmissionPollOutcome::Stopped(condition) => match condition {
            AdmissionStopCondition::Absent { worker_id } => {
                format!("the registry no longer lists worker {worker_id}")
            }
            AdmissionStopCondition::Inactive {
                status,
                attestation_error,
            } => attestation_error.as_ref().map_or_else(
                || format!("worker {worker_id} has status {status}"),
                |error| format!("worker {worker_id} has status {status}: {error}"),
            ),
            AdmissionStopCondition::FailedAttestation { attestation_error } => {
                attestation_error.as_ref().map_or_else(
                    || format!("worker {worker_id} failed attestation"),
                    |error| format!("worker {worker_id} failed attestation: {error}"),
                )
            }
            AdmissionStopCondition::Unreachable => {
                format!("worker {worker_id} is unreachable")
            }
            AdmissionStopCondition::FreshAttestation => {
                format!("The registry checked worker {worker_id}.")
            }
            AdmissionStopCondition::HeldUntil { timestamp } => format!(
                "probing is held until {timestamp}; run `gmcli check-streaming` after that"
            ),
            AdmissionStopCondition::KeepPolling => {
                format!("the registry is still checking worker {worker_id}")
            }
        },
        AdmissionPollOutcome::TimedOut(observations) if !observations.worker_observed => format!(
            "could not read the registry's worker list for {worker_id} within {} s (last error: {}); run `gmcli check-streaming`",
            timeout.as_secs(),
            observations
                .last_poll_error
                .as_deref()
                .unwrap_or("request timed out")
        ),
        AdmissionPollOutcome::TimedOut(AdmissionPollObservations {
            worker_observed: true,
            last_observed_status: Some(status),
            last_poll_error: Some(error),
            ..
        }) => format!(
            "worker {worker_id} was last seen {status} before reads failed (last error: {error}); run `gmcli check-streaming`"
        ),
        AdmissionPollOutcome::TimedOut(observations)
            if observations.attestation == AdmissionAttestationObservation::Never =>
        {
            format!(
                "the registry has not finished checking worker {worker_id} after {} s; run `gmcli check-streaming`",
                timeout.as_secs()
            )
        }
        AdmissionPollOutcome::TimedOut(observations)
            if observations.observe_first_attestation_baseline
                && observations.attestation != AdmissionAttestationObservation::Newer =>
        {
            format!(
                "worker {worker_id} showed no new attestation after {} s (a check may have finished before the first poll); run `gmcli check-streaming`",
                timeout.as_secs()
            )
        }
        AdmissionPollOutcome::TimedOut(observations)
            if observations.attestation == AdmissionAttestationObservation::Newer =>
        {
            format!(
                "worker {worker_id} showed a new attestation, but the registry did not finish checking it after {} s; run `gmcli check-streaming`",
                timeout.as_secs()
            )
        }
        AdmissionPollOutcome::TimedOut(_) => format!(
            "worker {worker_id} showed no new attestation after {} s; run `gmcli check-streaming`",
            timeout.as_secs()
        ),
        AdmissionPollOutcome::RegistryError(error) => {
            format!("registry check stopped: {error}")
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use chrono::{DateTime, Utc};
    use gm_miner_cli::{
        client::RegistryClient,
        config::{Config, NetworkEntry, TokenEntry},
        network::Network,
        types::{ProductOfferStatus, Provider, WorkerEntry},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, Request, ResponseTemplate,
    };

    use super::{
        admission_baseline_for_registered_worker, admission_outcome_line, admission_stop_condition,
        build_amazon_probe_request, check_streaming_lines, classify_amazon_streaming,
        find_sse_frame, format_tps, format_ttft, observe_amazon_sse_frame, observe_attestation,
        offer_detail_lines, poll_worker_admission, render_gateway_traffic, render_offer_table,
        worker_serves_offer, worker_view_lines, AdmissionAttestationObservation, AdmissionBaseline,
        AdmissionPollObservations, AdmissionPollOutcome, AdmissionStopCondition,
        AmazonRuntimeTarget, AmazonStreamObservation, StreamingVerdict, ADMISSION_POLL_TIMEOUT,
    };

    const NOW: &str = "2026-12-11T12:00:00Z";
    const BASELINE: &str = "2026-12-11T11:00:00Z";

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(NOW)
            .expect("valid test time")
            .with_timezone(&Utc)
    }

    fn known_baseline(timestamp: Option<&str>) -> AdmissionBaseline {
        AdmissionBaseline::Known(timestamp.map(str::to_owned))
    }

    fn worker(status: &str) -> WorkerEntry {
        serde_json::from_value(serde_json::json!({
            "worker_id": "worker-1",
            "endpoint": "https://worker-1-8080s.node.phala.network",
            "status": status,
            "last_attestation_at": null,
            "next_probe_at": null,
            "supported_models": {},
            "provider_slot_status": {},
            "metrics": []
        }))
        .expect("decode worker fixture")
    }

    fn offer(value: serde_json::Value) -> ProductOfferStatus {
        serde_json::from_value(value).expect("decode offer fixture")
    }

    fn config_for(server: &MockServer) -> Config {
        config_for_uri(server.uri())
    }

    fn config_for_uri(api_url: String) -> Config {
        let mut networks = HashMap::new();
        networks.insert(
            Network::Testnet.as_str().to_owned(),
            NetworkEntry {
                api_url: Some(api_url),
                tokens: Some(TokenEntry {
                    access_token: Some("test-token".to_owned()),
                    refresh_token: None,
                    token_expires_at: None,
                }),
                ..NetworkEntry::default()
            },
        );
        Config {
            active_network: Some(Network::Testnet.as_str().to_owned()),
            networks,
            ..Config::default()
        }
    }

    #[test]
    fn amazon_probe_uses_only_the_verified_ergo_worker_and_its_own_record() {
        use serde_json::json;

        let mut cfg = config_for_uri("https://example.com".to_owned());
        let mut workers = Vec::new();
        let versions = serde_json::from_value::<Vec<super::ImageVersion>>(json!([{
            "compose_hash": "a".repeat(64), "os_image_hash": "b".repeat(64),
            "created_at": NOW, "status": "supported", "features": ["bedrock-runtime-bindings-v1"]
        }]))
        .expect("approved image");
        for (id, models) in [
            ("first", json!(["other"])),
            ("second", json!(["other", "ergo-1.0"])),
        ] {
            cfg.networks
                .get_mut("testnet")
                .expect("network")
                .workers
                .push(
                    serde_json::from_value(json!({
                        "worker_id": id, "app_id": id, "app_name": id,
                        "node_secret": format!("test-{id}"), "backends": {"amazon":"bedrock"},
                        "provider_slots": {"amazon":["slot"]}
                    }))
                    .expect("record"),
                );
            let mut entry = worker("active");
            entry.worker_id = id.to_owned();
            entry.endpoint = format!("https://{id}-8080s.node.phala.network");
            entry.image_compose_hash = Some("a".repeat(64));
            entry.provider_slot_status = serde_json::from_value(json!({
                "amazon": {"slot":{"status":"verified", "models":models}}
            }))
            .expect("slot");
            workers.push(entry);
        }
        let target = super::amazon_runtime_target(&cfg, &workers, Some(&versions)).expect("target");
        assert_eq!(target.worker_id, "second");
        assert_eq!(target.node_secret, "test-second");
        assert_eq!(target.endpoint, workers[1].endpoint);
        workers[1].endpoint = workers[0].endpoint.clone();
        assert!(super::amazon_runtime_target(&cfg, &workers, Some(&versions)).is_err());
    }

    #[test]
    fn amazon_target_requires_the_locally_tracked_cvm_endpoint() {
        use gm_miner_cli::config::WorkerRecord;
        use serde_json::json;
        use std::collections::BTreeMap;

        let versions = serde_json::from_value::<Vec<super::ImageVersion>>(json!([{
            "compose_hash": "a".repeat(64), "os_image_hash": "b".repeat(64),
            "created_at": NOW, "status": "supported", "features": ["bedrock-runtime-bindings-v1"]
        }]))
        .expect("approved image");
        let mut worker = worker("active");
        worker.endpoint = "https://app_123-8080s.node.phala.network".to_owned();
        worker.image_compose_hash = Some("a".repeat(64));
        worker.provider_slot_status = serde_json::from_value(json!({
            "amazon": {"slot":{"status":"verified", "models":["ergo-1.0"]}}
        }))
        .expect("verified slot");
        let mut record = WorkerRecord {
            worker_id: "worker-1".to_owned(),
            app_id: "app_123".to_owned(),
            app_name: "worker".to_owned(),
            node_secret: "private-worker-secret".to_owned(),
            backends: Some(BTreeMap::from([(
                "amazon".to_owned(),
                "bedrock".to_owned(),
            )])),
            provider_slots: Some(BTreeMap::from([(
                "amazon".to_owned(),
                vec!["slot".to_owned()],
            )])),
            provisional_secondary: false,
        };

        let build_request = |worker: &WorkerEntry, record: &WorkerRecord| {
            let target = super::amazon_target_for_worker(worker, record, Some(&versions)).ok()?;
            let probe =
                super::openai_compatible_probe(Provider::Amazon, "ergo-1.0", &target.slot, 7);
            let client = gm_miner_cli::client::build_data_plane_probe_client().ok()?;
            super::build_amazon_probe_request(&client, &target, &probe).ok()
        };

        let request = build_request(&worker, &record).expect("tracked CVM request");
        assert_eq!(request.headers()["x-gm-node-key"], "private-worker-secret");

        worker.endpoint = "https://another-app-8080s.node.phala.network".to_owned();
        assert!(super::amazon_target_for_worker(&worker, &record, Some(&versions)).is_err());
        assert!(build_request(&worker, &record).is_none());

        worker.endpoint = "https://app_123-8080s.node.phala.network".to_owned();
        record.app_id.clear();
        assert!(super::amazon_target_for_worker(&worker, &record, Some(&versions)).is_err());
        assert!(build_request(&worker, &record).is_none());
    }

    #[test]
    fn amazon_probe_does_not_substitute_another_offered_model_for_ergo() {
        let bindings = [
            super::BedrockRuntimeModelBinding {
                model: "other".to_owned(),
                revision: 10,
            },
            super::BedrockRuntimeModelBinding {
                model: "ergo-1.0".to_owned(),
                revision: 7,
            },
        ];
        assert_eq!(super::select_amazon_binding(&bindings), Some(&bindings[1]));
        assert!(super::select_amazon_binding(&bindings[..1]).is_none());
    }

    #[test]
    fn runtime_probe_needs_an_ergo_echo_before_done() {
        let mut observation = AmazonStreamObservation::default();
        observe_amazon_sse_frame(
            br#"data: {"choices":[{"delta":{"content":"one"}}]}"#,
            Duration::ZERO,
            &mut observation,
        )
        .expect("content");
        observe_amazon_sse_frame(
            br#"data: {"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
            Duration::ZERO,
            &mut observation,
        ).expect("usage");
        assert!(
            observe_amazon_sse_frame(b"data: [DONE]", Duration::ZERO, &mut observation).is_err()
        );
        assert!(!observation.saw_done);
    }

    #[test]
    fn runtime_probe_rejects_a_different_model() {
        let mut observation = AmazonStreamObservation::default();
        for model in ["ergo-1.0", "other"] {
            let frame = format!(
                r#"data: {{"model":"{model}","choices":[{{"delta":{{"content":"one"}}}}]}}"#
            );
            let result =
                observe_amazon_sse_frame(frame.as_bytes(), Duration::ZERO, &mut observation);
            assert_eq!(result.is_ok(), model == "ergo-1.0");
        }
        assert_eq!(observation.content_offsets.len(), 1);
    }

    #[test]
    fn runtime_probe_rejects_an_oversized_complete_frame() {
        let frame = format!(
            ": {}\ndata: {{\"model\":\"ergo-1.0\"}}",
            "x".repeat(super::AMAZON_MAX_FRAME_BYTES)
        );
        assert!(observe_amazon_sse_frame(
            frame.as_bytes(),
            Duration::ZERO,
            &mut AmazonStreamObservation::default()
        )
        .is_err());
    }

    #[test]
    fn amazon_probe_requires_the_requested_token_counts() {
        let content = br#"data: {"model":"ergo-1.0","choices":[{"delta":{"content":"one"}}]}"#;
        for usage in [
            "null",
            "{}",
            r#"{"prompt_tokens":1,"completion_tokens":1,"total_tokens":3}"#,
        ] {
            let mut observation = AmazonStreamObservation::default();
            observe_amazon_sse_frame(content, Duration::ZERO, &mut observation).expect("content");
            let frame = format!(r#"data: {{"choices":[],"usage":{usage}}}"#);
            let result =
                observe_amazon_sse_frame(frame.as_bytes(), Duration::ZERO, &mut observation)
                    .and_then(|()| {
                        observe_amazon_sse_frame(b"data: [DONE]", Duration::ZERO, &mut observation)
                    });
            assert!(result.is_err(), "accepted {usage}");
            assert!(!observation.saw_done);
        }
    }

    #[test]
    fn amazon_probe_needs_usage_for_the_last_content() {
        let mut observation = AmazonStreamObservation::default();
        for frame in [
            br#"data: {"model":"ergo-1.0","usage":{"prompt_tokens":2,"completion_tokens":1}}"#
                .as_slice(),
            br#"data: {"choices":[{"delta":{"content":"more"}}],"usage":null}"#.as_slice(),
        ] {
            observe_amazon_sse_frame(frame, Duration::ZERO, &mut observation).expect("chunk");
        }
        assert!(
            observe_amazon_sse_frame(b"data: [DONE]", Duration::ZERO, &mut observation).is_err()
        );
    }

    #[test]
    fn amazon_probe_rejects_in_stream_errors_and_data_after_done() {
        let mut observation = AmazonStreamObservation::default();
        let content = br#"data: {"model":"ergo-1.0","choices":[{"delta":{"content":"one"}}]}"#;
        observe_amazon_sse_frame(content, Duration::ZERO, &mut observation).expect("content");
        assert!(observe_amazon_sse_frame(
            br#"data: {"error":{"message":"stopped"}}"#,
            Duration::ZERO,
            &mut observation
        )
        .is_err());
        observe_amazon_sse_frame(
            br#"data: {"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
            Duration::ZERO,
            &mut observation,
        )
        .expect("usage");
        observe_amazon_sse_frame(b"data: [DONE]", Duration::ZERO, &mut observation).expect("done");
        assert!(observe_amazon_sse_frame(content, Duration::ZERO, &mut observation).is_err());
    }

    #[test]
    fn amazon_probe_request_has_streaming_chat_and_runtime_guard_headers() {
        let target = AmazonRuntimeTarget {
            worker_id: "worker-1".to_owned(),
            endpoint: "https://app_123-8080s.node.phala.network".to_owned(),
            node_secret: "node-secret-test-1234".to_owned(),
            slot: "slot-abc".to_owned(),
        };
        let probe = super::openai_compatible_probe(Provider::Amazon, "ergo-1.0", &target.slot, 17);
        assert_eq!(probe.provider, Provider::Amazon);

        let client = gm_miner_cli::client::build_data_plane_probe_client()
            .expect("build data-plane probe client");
        let request = build_amazon_probe_request(&client, &target, &probe)
            .expect("build Amazon streaming request");
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url().path(), "/v1/chat/completions");
        let headers = request.headers();
        assert_eq!(headers["x-gm-provider"], "amazon");
        assert_eq!(headers["x-gm-node-key"], "node-secret-test-1234");
        assert_eq!(headers["x-gm-upstream-slot"], "slot-abc");
        assert_eq!(
            headers["x-gm-execution-policy"],
            "exact-canonical-no-replay-v1"
        );
        assert_eq!(headers["x-gm-model-binding-revision"], "17");
        assert_eq!(headers["accept"], "text/event-stream");
        assert_eq!(headers["content-type"], "application/json");
        assert!(!headers.contains_key("authorization"));

        let body: serde_json::Value = serde_json::from_slice(
            request
                .body()
                .and_then(reqwest::Body::as_bytes)
                .expect("JSON request body"),
        )
        .expect("parse request body");
        assert_eq!(body["model"], "ergo-1.0");
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"]["include_usage"], true);
        assert_eq!(body["max_tokens"], 32);
        assert_eq!(body["messages"][0]["role"], "user");
    }

    #[test]
    fn amazon_sse_observer_tracks_content_usage_and_done_frames() {
        let mut observation = AmazonStreamObservation::default();
        let frames = [
            br#"data: {"model":"ergo-1.0","choices":[{"delta":{"content":"one"}}]}"#.as_slice(),
            br#"data: {"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#.as_slice(),
            b"data: [DONE]".as_slice(),
        ];
        for frame in frames {
            observe_amazon_sse_frame(frame, Duration::from_millis(300), &mut observation)
                .expect("valid SSE frame");
        }
        assert_eq!(observation.content_offsets, [Duration::from_millis(300)]);
        assert!(observation.last_chunk_has_usage);
        assert!(observation.saw_done);
    }

    #[test]
    fn amazon_sse_frame_finder_handles_lf_and_crlf() {
        assert_eq!(find_sse_frame(b"data: x\n\ndata: y"), Some((7, 9)));
        assert_eq!(find_sse_frame(b"data: x\r\n\r\ndata: y"), Some((7, 11)));
        assert_eq!(find_sse_frame(b"data: x\n\r\ndata: y"), Some((7, 10)));
        assert_eq!(find_sse_frame(b"data: x\r\n\ndata: y"), Some((7, 10)));
    }

    #[tokio::test]
    async fn probe_requires_a_complete_done_event() {
        let server = MockServer::start().await;
        let body = concat!(
            "data: {\"model\":\"ergo-1.0\",\"choices\":[{\"delta\":{\"content\":\"one\"}}]}\n\n",
            "data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\n",
            "data: [DONE]\n"
        );
        for (route, ending, valid) in [("complete", "\n", true), ("cut", "", false)] {
            Mock::given(method("GET"))
                .and(path(format!("/{route}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(format!("{body}{ending}")))
                .mount(&server)
                .await;
            let response = reqwest::get(format!("{}/{route}", server.uri()))
                .await
                .expect("response");
            assert_eq!(
                super::read_amazon_stream(response, Instant::now())
                    .await
                    .is_ok(),
                valid,
                "{route}"
            );
        }
    }

    #[test]
    fn amazon_stream_classifier_requires_distributed_content_frames() {
        assert_eq!(
            classify_amazon_streaming(&[
                Duration::from_secs(1),
                Duration::from_millis(1300),
                Duration::from_millis(1600),
                Duration::from_secs(2),
            ]),
            StreamingVerdict::Streaming
        );
        assert_eq!(
            classify_amazon_streaming(&[
                Duration::from_secs(1),
                Duration::from_millis(1100),
                Duration::from_millis(1200),
                Duration::from_millis(1250),
            ]),
            StreamingVerdict::Buffered
        );
    }

    fn list_body(workers: &[serde_json::Value]) -> serde_json::Value {
        serde_json::json!({"workers": workers, "consecutive_ok_required": 2})
    }

    fn worker_json(
        worker_id: &str,
        status: &str,
        last_attestation_at: Option<&str>,
        next_probe_at: Option<&str>,
        attestation_error: Option<&str>,
    ) -> serde_json::Value {
        serde_json::json!({
            "worker_id": worker_id,
            "endpoint": "https://worker-1-8080s.node.phala.network",
            "status": status,
            "last_attestation_at": last_attestation_at,
            "next_probe_at": next_probe_at,
            "attestation_error": attestation_error,
            "supported_models": {},
            "provider_slot_status": {},
            "metrics": []
        })
    }

    fn assert_uniform(lines: &[String]) {
        let width = lines[0].chars().count();
        for line in lines {
            assert_eq!(
                line.chars().count(),
                width,
                "line is not the table's width:\n{}",
                lines.join("\n")
            );
        }
    }

    #[test]
    fn admission_condition_a_stops_when_worker_is_absent() {
        assert_eq!(
            admission_stop_condition(None, "worker-1", &known_baseline(None), now()),
            AdmissionStopCondition::Absent {
                worker_id: "worker-1".to_owned()
            }
        );
    }

    #[test]
    fn absent_worker_stops_even_with_observe_first_baseline() {
        assert_eq!(
            admission_stop_condition(None, "worker-1", &AdmissionBaseline::ObserveFirst, now(),),
            AdmissionStopCondition::Absent {
                worker_id: "worker-1".to_owned()
            }
        );
    }

    #[test]
    fn admission_timeout_messages_match_only_the_observed_state() {
        let no_list_read = AdmissionPollOutcome::TimedOut(AdmissionPollObservations {
            last_poll_error: Some(
                "GET /miners/hotkey/workers returned 503 Service Unavailable".to_owned(),
            ),
            ..AdmissionPollObservations::default()
        });
        assert_eq!(
            admission_outcome_line("worker-1", &no_list_read, Duration::from_secs(180)),
            "could not read the registry's worker list for worker-1 within 180 s (last error: GET /miners/hotkey/workers returned 503 Service Unavailable); run `gmcli check-streaming`"
        );

        let never_attested = AdmissionPollOutcome::TimedOut(AdmissionPollObservations {
            worker_observed: true,
            ..AdmissionPollObservations::default()
        });
        assert_eq!(
            admission_outcome_line("worker-1", &never_attested, Duration::from_secs(180)),
            "the registry has not finished checking worker worker-1 after 180 s; run `gmcli check-streaming`"
        );

        let unchanged_observe_first = AdmissionPollOutcome::TimedOut(AdmissionPollObservations {
            worker_observed: true,
            last_observed_status: Some("pending".to_owned()),
            attestation: AdmissionAttestationObservation::Present,
            observe_first_attestation_baseline: true,
            last_poll_error: None,
        });
        assert_eq!(
            admission_outcome_line("worker-1", &unchanged_observe_first, Duration::from_secs(180)),
            "worker worker-1 showed no new attestation after 180 s (a check may have finished before the first poll); run `gmcli check-streaming`"
        );

        let new_attestation = AdmissionPollOutcome::TimedOut(AdmissionPollObservations {
            worker_observed: true,
            attestation: AdmissionAttestationObservation::Newer,
            ..AdmissionPollObservations::default()
        });
        assert_eq!(
            admission_outcome_line("worker-1", &new_attestation, Duration::from_secs(180)),
            "worker worker-1 showed a new attestation, but the registry did not finish checking it after 180 s; run `gmcli check-streaming`"
        );
    }

    #[test]
    fn observe_first_baseline_tracks_whether_its_attestation_advanced() {
        let mut observations = AdmissionPollObservations::default();
        observe_attestation(
            &mut observations,
            BASELINE,
            &AdmissionBaseline::ObserveFirst,
        );
        assert_eq!(
            observations.attestation,
            AdmissionAttestationObservation::Present
        );
        assert!(observations.observe_first_attestation_baseline);

        let baseline = known_baseline(Some(BASELINE));
        observe_attestation(&mut observations, BASELINE, &baseline);
        assert_eq!(
            observations.attestation,
            AdmissionAttestationObservation::Present
        );

        observe_attestation(&mut observations, "2026-12-11T11:00:01Z", &baseline);
        assert_eq!(
            observations.attestation,
            AdmissionAttestationObservation::Newer
        );
    }

    #[test]
    fn admission_condition_b_stops_for_deregistered_or_suspended_workers() {
        for status in ["deregistered", "suspended"] {
            assert_eq!(
                admission_stop_condition(
                    Some(&worker(status)),
                    "worker-1",
                    &known_baseline(None),
                    now(),
                ),
                AdmissionStopCondition::Inactive {
                    status: status.to_owned(),
                    attestation_error: None
                }
            );
        }
    }

    #[test]
    fn admission_condition_c_stops_and_reports_failed_attestation() {
        let failed = worker_json(
            "worker-1",
            "failed_attestation",
            None,
            None,
            Some("image hash mismatch"),
        );
        let worker: WorkerEntry = serde_json::from_value(failed).expect("decode worker");
        let condition =
            admission_stop_condition(Some(&worker), "worker-1", &known_baseline(None), now());
        assert_eq!(
            condition,
            AdmissionStopCondition::FailedAttestation {
                attestation_error: Some("image hash mismatch".to_owned())
            }
        );
        let outcome = AdmissionPollOutcome::Stopped(condition);
        assert!(
            admission_outcome_line("worker-1", &outcome, ADMISSION_POLL_TIMEOUT)
                .contains("image hash mismatch")
        );
    }

    #[test]
    fn admission_condition_d_stops_for_unreachable_worker() {
        assert_eq!(
            admission_stop_condition(
                Some(&worker("unreachable")),
                "worker-1",
                &known_baseline(None),
                now(),
            ),
            AdmissionStopCondition::Unreachable
        );
    }

    #[test]
    fn admission_condition_e_accepts_active_worker_with_fresh_attestation() {
        let active = worker_json(
            "worker-1",
            "active",
            Some("2026-12-11T11:30:00Z"),
            None,
            None,
        );
        let worker: WorkerEntry = serde_json::from_value(active).expect("decode worker");
        assert_eq!(
            admission_stop_condition(
                Some(&worker),
                "worker-1",
                &known_baseline(Some(BASELINE)),
                now(),
            ),
            AdmissionStopCondition::FreshAttestation
        );
    }

    #[test]
    fn admission_condition_f_stops_for_first_probe_hold_over_60_seconds() {
        let held = worker_json(
            "worker-1",
            "pending",
            None,
            Some("2026-12-11T12:01:01Z"),
            None,
        );
        let worker: WorkerEntry = serde_json::from_value(held).expect("decode worker");
        assert_eq!(
            admission_stop_condition(Some(&worker), "worker-1", &known_baseline(None), now()),
            AdmissionStopCondition::HeldUntil {
                timestamp: "2026-12-11T12:01:01Z".to_owned()
            }
        );
    }

    #[test]
    fn admission_condition_g_keeps_polling_for_pending_worker() {
        assert_eq!(
            admission_stop_condition(
                Some(&worker("pending")),
                "worker-1",
                &known_baseline(None),
                now(),
            ),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn pending_worker_with_fresh_attestation_keeps_polling() {
        let pending = worker_json(
            "worker-1",
            "pending",
            Some("2026-12-11T11:30:00Z"),
            None,
            None,
        );
        let worker: WorkerEntry = serde_json::from_value(pending).expect("decode worker");
        assert_eq!(
            admission_stop_condition(
                Some(&worker),
                "worker-1",
                &known_baseline(Some(BASELINE)),
                now(),
            ),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn active_worker_with_unchanged_baseline_keeps_polling() {
        let active = worker_json("worker-1", "active", Some(BASELINE), None, None);
        let worker: WorkerEntry = serde_json::from_value(active).expect("decode worker");
        assert_eq!(
            admission_stop_condition(
                Some(&worker),
                "worker-1",
                &known_baseline(Some(BASELINE)),
                now(),
            ),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn registration_baseline_lookup_uses_returned_worker_id() {
        let pre_registration_record_id = "";
        let registered_worker_id = "worker-1";
        assert_ne!(pre_registration_record_id, registered_worker_id);

        let snapshot = HashMap::from([
            ("worker-1".to_owned(), Some(BASELINE.to_owned())),
            (
                "different-worker".to_owned(),
                Some("2026-12-11T10:00:00Z".to_owned()),
            ),
        ]);
        let baseline =
            admission_baseline_for_registered_worker(Some(&snapshot), registered_worker_id);
        let baseline_if_local_id_were_used =
            admission_baseline_for_registered_worker(Some(&snapshot), pre_registration_record_id);
        assert_eq!(
            baseline,
            AdmissionBaseline::Known(Some(BASELINE.to_owned()))
        );
        assert_eq!(
            baseline_if_local_id_were_used,
            AdmissionBaseline::Known(None)
        );

        let active = worker_json("worker-1", "active", Some(BASELINE), None, None);
        let worker: WorkerEntry = serde_json::from_value(active).expect("decode worker");
        assert_eq!(
            admission_stop_condition(Some(&worker), registered_worker_id, &baseline, now()),
            AdmissionStopCondition::KeepPolling
        );
        assert_eq!(
            admission_stop_condition(
                Some(&worker),
                registered_worker_id,
                &baseline_if_local_id_were_used,
                now(),
            ),
            AdmissionStopCondition::FreshAttestation
        );
    }

    #[test]
    fn unavailable_snapshot_uses_observe_first_baseline() {
        let baseline = admission_baseline_for_registered_worker(None, "worker-1");
        assert_eq!(baseline, AdmissionBaseline::ObserveFirst);
        let active = worker_json("worker-1", "active", Some(BASELINE), None, None);
        let worker: WorkerEntry = serde_json::from_value(active).expect("decode worker");
        assert_eq!(
            admission_stop_condition(Some(&worker), "worker-1", &baseline, now()),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn older_attestation_timestamp_is_not_fresh() {
        let older = worker_json(
            "worker-1",
            "active",
            Some("2026-12-11T10:59:59Z"),
            None,
            None,
        );
        let worker: WorkerEntry = serde_json::from_value(older).expect("decode worker");
        assert_eq!(
            admission_stop_condition(
                Some(&worker),
                "worker-1",
                &known_baseline(Some(BASELINE)),
                now(),
            ),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn same_instant_with_different_offset_is_not_fresh() {
        let same_instant = worker_json(
            "worker-1",
            "active",
            Some("2026-12-11T12:00:00+01:00"),
            None,
            None,
        );
        let worker: WorkerEntry = serde_json::from_value(same_instant).expect("decode worker");
        assert_eq!(
            admission_stop_condition(
                Some(&worker),
                "worker-1",
                &known_baseline(Some(BASELINE)),
                now(),
            ),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn malformed_current_attestation_timestamp_is_not_fresh() {
        let malformed = worker_json("worker-1", "active", Some("not-a-timestamp"), None, None);
        let worker: WorkerEntry = serde_json::from_value(malformed).expect("decode worker");
        assert_eq!(
            admission_stop_condition(Some(&worker), "worker-1", &known_baseline(None), now(),),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[test]
    fn first_probe_hold_at_exactly_60_seconds_keeps_polling() {
        let held = worker_json(
            "worker-1",
            "pending",
            None,
            Some("2026-12-11T12:01:00Z"),
            None,
        );
        let worker: WorkerEntry = serde_json::from_value(held).expect("decode worker");
        assert_eq!(
            admission_stop_condition(Some(&worker), "worker-1", &known_baseline(None), now()),
            AdmissionStopCondition::KeepPolling
        );
    }

    #[tokio::test]
    async fn admission_poll_succeeds_after_pending_then_fresh_active_response() {
        let server = MockServer::start().await;
        let responses = Arc::new(AtomicUsize::new(0));
        let responder = Arc::clone(&responses);
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(move |_request: &Request| {
                let response = if responder.fetch_add(1, Ordering::SeqCst) == 0 {
                    list_body(&[worker_json("worker-1", "pending", None, None, None)])
                } else {
                    serde_json::json!({
                        "workers": [worker_json(
                            "worker-1",
                            "active",
                            Some("2026-12-11T11:30:00Z"),
                            None,
                            None,
                        )],
                        "consecutive_ok_required": 7
                    })
                };
                ResponseTemplate::new(200).set_body_json(response)
            })
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(Some(BASELINE)),
            Duration::from_millis(1),
            Duration::from_millis(250),
        )
        .await;
        assert!(matches!(
            &outcome,
            AdmissionPollOutcome::Checked(_, consecutive_ok_required)
                if *consecutive_ok_required == 7
        ));
        if let AdmissionPollOutcome::Checked(worker, consecutive_ok_required) = outcome {
            assert_eq!(worker.status, "active");
            assert_eq!(consecutive_ok_required, 7);
        }
        assert_eq!(responses.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn observe_first_baseline_waits_for_a_later_attestation() {
        let server = MockServer::start().await;
        let responses = Arc::new(AtomicUsize::new(0));
        let responder = Arc::clone(&responses);
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(move |_request: &Request| {
                let response_number = responder.fetch_add(1, Ordering::SeqCst);
                let worker = match response_number {
                    0 => worker_json("worker-1", "active", Some(BASELINE), None, None),
                    _ => worker_json(
                        "worker-1",
                        "active",
                        Some("2026-12-11T11:00:01Z"),
                        None,
                        None,
                    ),
                };
                ResponseTemplate::new(200).set_body_json(list_body(&[worker]))
            })
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &AdmissionBaseline::ObserveFirst,
            Duration::from_millis(1),
            Duration::from_millis(250),
        )
        .await;

        assert!(matches!(outcome, AdmissionPollOutcome::Checked(_, _)));
        assert_eq!(responses.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn observe_first_timeout_explains_a_check_finished_before_first_poll() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(list_body(&[worker_json(
                    "worker-1",
                    "active",
                    Some(BASELINE),
                    None,
                    None,
                )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &AdmissionBaseline::ObserveFirst,
            Duration::from_millis(1),
            Duration::from_millis(20),
        )
        .await;
        let message = admission_outcome_line("worker-1", &outcome, Duration::from_secs(20));

        assert!(matches!(outcome, AdmissionPollOutcome::TimedOut(_)));
        assert_eq!(
            message,
            "worker worker-1 showed no new attestation after 20 s (a check may have finished before the first poll); run `gmcli check-streaming`"
        );
    }

    #[tokio::test]
    async fn admission_poll_uses_registry_date_for_first_probe_hold() {
        let server = MockServer::start().await;
        let registry_time = DateTime::parse_from_rfc2822("Wed, 11 Dec 2024 12:00:00 GMT")
            .expect("valid HTTP date")
            .with_timezone(&Utc);
        let next_probe_at = (registry_time + chrono::Duration::seconds(120))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("date", "Wed, 11 Dec 2024 12:00:00 GMT")
                    .set_body_json(list_body(&[worker_json(
                        "worker-1",
                        "pending",
                        None,
                        Some(&next_probe_at),
                        None,
                    )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;

        assert!(matches!(
            outcome,
            AdmissionPollOutcome::Stopped(AdmissionStopCondition::HeldUntil { .. })
        ));
    }

    #[tokio::test]
    async fn admission_poll_falls_back_to_local_time_for_invalid_date() {
        let server = MockServer::start().await;
        let next_probe_at = (Utc::now() + chrono::Duration::seconds(120)).to_rfc3339();
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("date", "not an HTTP date")
                    .set_body_json(list_body(&[worker_json(
                        "worker-1",
                        "pending",
                        None,
                        Some(&next_probe_at),
                        None,
                    )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;

        assert!(matches!(
            outcome,
            AdmissionPollOutcome::Stopped(AdmissionStopCondition::HeldUntil { .. })
        ));
    }

    #[tokio::test]
    async fn admission_poll_stops_with_parse_error_for_malformed_json() {
        let server = MockServer::start().await;
        let responses = Arc::new(AtomicUsize::new(0));
        let responder = Arc::clone(&responses);
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(move |_request: &Request| {
                responder.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_string("{")
            })
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;

        assert!(matches!(
            outcome,
            AdmissionPollOutcome::RegistryError(error)
                if error.contains("parse worker list response")
        ));
        assert_eq!(responses.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn admission_poll_deadline_covers_a_slow_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(500))
                    .set_body_json(list_body(&[worker_json(
                        "worker-1", "pending", None, None, None,
                    )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let started_at = Instant::now();
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(50),
        )
        .await;
        let elapsed = started_at.elapsed();

        assert!(matches!(outcome, AdmissionPollOutcome::TimedOut(_)));
        assert_eq!(
            admission_outcome_line("worker-1", &outcome, Duration::from_secs(180)),
            "could not read the registry's worker list for worker-1 within 180 s (last error: request timed out); run `gmcli check-streaming`"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "poll took {elapsed:?}, expected less than 300 ms"
        );
    }

    #[tokio::test]
    async fn admission_poll_failed_attestation_stops_with_error_text() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(list_body(&[worker_json(
                    "worker-1",
                    "failed_attestation",
                    None,
                    None,
                    Some("quote verification failed"),
                )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;
        assert!(
            admission_outcome_line("worker-1", &outcome, ADMISSION_POLL_TIMEOUT)
                .contains("quote verification failed")
        );
    }

    #[tokio::test]
    async fn admission_poll_stops_when_worker_is_absent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(list_body(&[worker_json(
                    "another-worker",
                    "active",
                    Some("2026-12-11T11:30:00Z"),
                    None,
                    None,
                )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;
        assert!(
            admission_outcome_line("worker-1", &outcome, ADMISSION_POLL_TIMEOUT)
                .contains("the registry no longer lists worker worker-1")
        );
    }

    #[tokio::test]
    async fn admission_poll_times_out_for_always_pending_worker() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(list_body(&[worker_json(
                    "worker-1", "pending", None, None, None,
                )])),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let started_at = Instant::now();
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(2),
            Duration::from_millis(25),
        )
        .await;
        let elapsed = started_at.elapsed();
        assert!(matches!(outcome, AdmissionPollOutcome::TimedOut(_)));
        assert_eq!(
            admission_outcome_line("worker-1", &outcome, Duration::from_secs(180)),
            "the registry has not finished checking worker worker-1 after 180 s; run `gmcli check-streaming`"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "poll took {elapsed:?}, expected less than 2 seconds"
        );
    }

    #[tokio::test]
    async fn admission_poll_timeout_after_observation_reports_last_status_and_read_error() {
        let server = MockServer::start().await;
        let requests = Arc::new(AtomicUsize::new(0));
        let responder = Arc::clone(&requests);
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(move |_request: &Request| {
                if responder.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(200).set_body_json(list_body(&[worker_json(
                        "worker-1", "pending", None, None, None,
                    )]))
                } else {
                    ResponseTemplate::new(503)
                }
            })
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(2),
            Duration::from_millis(100),
        )
        .await;

        assert!(matches!(outcome, AdmissionPollOutcome::TimedOut(_)));
        assert!(requests.load(Ordering::SeqCst) > 2);
        assert_eq!(
            admission_outcome_line("worker-1", &outcome, Duration::from_secs(180)),
            "worker worker-1 was last seen pending before reads failed (last error: GET /miners/hotkey/workers returned 503 Service Unavailable); run `gmcli check-streaming`"
        );
    }

    #[tokio::test]
    async fn admission_poll_timeout_reports_the_last_server_error_when_no_list_was_read() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(20),
        )
        .await;

        assert_eq!(
            admission_outcome_line("worker-1", &outcome, Duration::from_secs(180)),
            "could not read the registry's worker list for worker-1 within 180 s (last error: GET /miners/hotkey/workers returned 503 Service Unavailable); run `gmcli check-streaming`"
        );
    }

    #[tokio::test]
    async fn admission_poll_retries_server_error_then_succeeds() {
        let server = MockServer::start().await;
        let responses = Arc::new(AtomicUsize::new(0));
        let responder = Arc::clone(&responses);
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(move |_request: &Request| {
                if responder.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(503)
                } else {
                    ResponseTemplate::new(200).set_body_json(list_body(&[worker_json(
                        "worker-1",
                        "active",
                        Some("2026-12-11T11:30:00Z"),
                        None,
                        None,
                    )]))
                }
            })
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(Some(BASELINE)),
            Duration::from_millis(1),
            Duration::from_millis(250),
        )
        .await;
        assert!(matches!(outcome, AdmissionPollOutcome::Checked(_, _)));
        assert_eq!(responses.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn admission_poll_stops_on_unauthorized_response() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"detail": "login expired"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;
        let line = admission_outcome_line("worker-1", &outcome, ADMISSION_POLL_TIMEOUT);
        assert!(
            line.contains("authentication expired — run `gmcli login` again"),
            "{line}"
        );
    }

    #[tokio::test]
    async fn admission_poll_stops_on_unauthorized_response_with_truncated_body() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test registry listener");
        let address = listener.local_addr().expect("read test listener address");
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepted_connections);
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.expect("accept registry request");
                accepted.fetch_add(1, Ordering::SeqCst);

                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                loop {
                    let bytes_read = socket
                        .read(&mut buffer)
                        .await
                        .expect("read registry request");
                    if bytes_read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..bytes_read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }

                socket
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\ncontent-length: 128\r\n\r\n{\"detail\":\"x\"}",
                    )
                    .await
                    .expect("write truncated unauthorized response");
            }
        });

        let mut client = RegistryClient::new(config_for_uri(format!("http://{address}")));
        let outcome = poll_worker_admission(
            &mut client,
            "hotkey",
            "worker-1",
            &known_baseline(None),
            Duration::from_millis(1),
            Duration::from_millis(100),
        )
        .await;
        let line = admission_outcome_line("worker-1", &outcome, ADMISSION_POLL_TIMEOUT);

        assert!(
            line.contains("authentication expired — run `gmcli login` again"),
            "{line}"
        );
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 1);

        server.abort();
    }

    fn registry_offer_view_fixtures() -> (WorkerEntry, Vec<ProductOfferStatus>) {
        let mut worker = worker("active");
        worker
            .supported_models
            .insert("anthropic".to_owned(), vec!["claude-sonnet-4-6".to_owned()]);
        worker.provider_slot_status.insert(
            "deepinfra".to_owned(),
            std::collections::BTreeMap::from([(
                "slot-a".to_owned(),
                serde_json::from_value(serde_json::json!({
                    "status": "verified",
                    "models": ["GLM-5.2-upstream"]
                }))
                .expect("decode verified slot"),
            )]),
        );
        worker.metrics = serde_json::from_value(serde_json::json!([
            {
                "provider": "anthropic",
                "model": "claude-sonnet-4-6",
                "ttft_ewma_ms": 12.6,
                "tps_ewma": 0.05,
                "success_rate": 0.9,
                "requests_total": 7
            },
            {
                "provider": "deepinfra",
                "model": "GLM-5.2-upstream",
                "ttft_ewma_ms": null,
                "tps_ewma": 4.26,
                "success_rate": null,
                "requests_total": 3
            }
        ]))
        .expect("decode worker metrics");

        let offers = vec![
            offer(serde_json::json!({
                "provider": "anthropic",
                "model": "claude-sonnet-4-6",
                "is_offered": true,
                "is_eligible": true
            })),
            offer(serde_json::json!({
                "provider": "deepinfra",
                "model": "zai-org/GLM-5.2",
                "upstream_model": "GLM-5.2-upstream",
                "is_offered": true,
                "is_eligible": true
            })),
            offer(serde_json::json!({
                "provider": "openai",
                "model": "gpt-5.5",
                "is_offered": true,
                "is_eligible": false,
                "ineligible_reason": "capability_probe_failed",
                "ineligible_hint": "check the upstream key"
            })),
            offer(serde_json::json!({
                "provider": "google",
                "model": "gemini-2.5-pro",
                "is_offered": true,
                "is_eligible": true
            })),
            offer(serde_json::json!({
                "provider": "openai",
                "model": "withdrawn-model",
                "is_offered": false,
                "is_eligible": false
            })),
        ];
        (worker, offers)
    }

    #[test]
    fn registry_offer_view_separates_coverage_eligibility_and_gateway_traffic() {
        let (worker, offers) = registry_offer_view_fixtures();

        let rows = render_offer_table(&worker, &offers);
        assert_uniform(&rows);
        assert!(rows[0].contains("PROVIDER"));
        assert!(rows[0].contains("MODEL"));
        assert!(rows[0].contains("ON WORKER"));
        assert!(rows[0].contains("ELIGIBLE"));
        assert!(!rows[0].contains("TTFT"));
        assert!(!rows[0].contains("TPS"));
        assert!(!rows[0].contains("REQUESTS"));
        assert_eq!(
            rows[2].split_whitespace().collect::<Vec<_>>(),
            ["anthropic", "claude-sonnet-4-6", "yes", "yes"]
        );
        assert_eq!(
            rows[3].split_whitespace().collect::<Vec<_>>(),
            ["deepinfra", "zai-org/GLM-5.2", "yes", "yes"]
        );
        assert_eq!(
            rows[4].split_whitespace().collect::<Vec<_>>(),
            ["openai", "gpt-5.5", "no", "no"]
        );
        assert_eq!(
            rows[5].split_whitespace().collect::<Vec<_>>(),
            ["google", "gemini-2.5-pro", "no", "yes"]
        );

        let traffic = render_gateway_traffic(&worker);
        assert_eq!(traffic[0], "  Gateway traffic:");
        assert_uniform(&traffic[1..]);
        assert_eq!(
            traffic[3].split_whitespace().collect::<Vec<_>>(),
            ["anthropic", "claude-sonnet-4-6", "13", "0.1", "90.0%", "7"]
        );
        assert_eq!(
            traffic[4].split_whitespace().collect::<Vec<_>>(),
            ["deepinfra", "GLM-5.2-upstream", "-", "4.3", "-", "3"]
        );

        let details = offer_detail_lines(&worker, &offers);
        assert!(details.iter().any(|line| {
            line == "  openai/gpt-5.5: capability_probe_failed — check the upstream key"
        }));
        assert!(details
            .iter()
            .any(|line| line == "  google/gemini-2.5-pro: not served by this worker"));
        assert!(!details.iter().any(|line| line.contains("withdrawn-model")));
    }

    #[test]
    fn slot_coverage_table_cells_distinguish_coverage_from_eligibility() {
        for (slot_status, slot_model, is_eligible, expected_on_worker, expected_eligible) in [
            ("unverified", "supplier-model", true, "no", "yes"),
            ("verified", "different-model", true, "no", "yes"),
            ("verified", "supplier-model", false, "yes", "no"),
        ] {
            let mut worker = worker("active");
            worker.provider_slot_status.insert(
                "deepinfra".to_owned(),
                std::collections::BTreeMap::from([(
                    "slot-a".to_owned(),
                    serde_json::from_value(serde_json::json!({
                        "status": slot_status,
                        "models": [slot_model]
                    }))
                    .expect("decode provider slot"),
                )]),
            );
            let offer = offer(serde_json::json!({
                "provider": "deepinfra",
                "model": "buyer-product",
                "upstream_model": "supplier-model",
                "is_offered": true,
                "is_eligible": is_eligible
            }));
            let rows = render_offer_table(&worker, &[offer]);
            assert!(rows[0].contains("PROVIDER"));
            assert!(rows[0].contains("MODEL"));
            assert!(rows[0].contains("ON WORKER"));
            assert!(rows[0].contains("ELIGIBLE"));
            assert_eq!(
                rows[2].split_whitespace().collect::<Vec<_>>(),
                [
                    "deepinfra",
                    "buyer-product",
                    expected_on_worker,
                    expected_eligible
                ],
                "slot status {slot_status} and model {slot_model}"
            );
        }
    }

    #[test]
    fn fractional_metrics_do_not_truncate_to_zero() {
        assert_eq!(format_ttft(Some(0.4)), "<1");
        assert_eq!(format_tps(Some(0.04)), "<0.1");
        assert_eq!(format_tps(Some(22.26)), "22.3");
        assert_eq!(format_ttft(None), "-");
        assert_eq!(format_tps(None), "-");
    }

    #[test]
    fn upstream_model_matches_sourcing_offers_but_not_other_providers() {
        let mut worker = worker("active");
        worker.supported_models.insert(
            "deepinfra".to_owned(),
            vec!["deepinfra-upstream-id".to_owned()],
        );
        worker.supported_models.insert(
            "anthropic".to_owned(),
            vec!["anthropic-upstream-id".to_owned()],
        );
        let deepinfra = offer(serde_json::json!({
            "provider": "deepinfra",
            "model": "catalog-model",
            "upstream_model": "deepinfra-upstream-id",
            "is_offered": true,
            "is_eligible": true
        }));
        let anthropic = offer(serde_json::json!({
            "provider": "anthropic",
            "model": "catalog-model",
            "upstream_model": "anthropic-upstream-id",
            "is_offered": true,
            "is_eligible": true
        }));

        assert!(worker_serves_offer(&worker, &deepinfra));
        assert!(!worker_serves_offer(&worker, &anthropic));
    }

    #[test]
    fn worker_view_shows_last_attestation_and_attestation_error_once() {
        let mut failed_worker = worker("failed_attestation");
        failed_worker.last_attestation_at = Some("2026-12-11T11:59:30Z".to_owned());
        failed_worker.attestation_error = Some("image hash mismatch".to_owned());

        let lines = worker_view_lines(&failed_worker, &[], None, 0, now());

        assert!(lines
            .iter()
            .any(|line| line
                == "  last successful attestation: 2026-12-11T11:59:30Z (30 seconds ago)"));
        assert!(!lines.iter().any(|line| line.contains("due now")));
        let never_lines = worker_view_lines(&worker("pending"), &[], None, 0, now());
        assert!(never_lines
            .iter()
            .any(|line| line == "  last successful attestation: never"));
        assert!(never_lines
            .iter()
            .any(|line| line == "  Gateway traffic: none recorded for this worker yet"));
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("image hash mismatch"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn empty_registry_worker_list_says_nothing_was_checked() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hotkey": "hotkey",
                "status": "registered",
                "last_attestation_at": null,
                "image_compose_hash": null,
                "products": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(ResponseTemplate::new(200).set_body_json(list_body(&[])))
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let lines = check_streaming_lines(&mut client)
            .await
            .expect("check view");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("no live worker for hotkey on testnet"));
        assert!(lines[0].contains("Nothing was checked"));
    }

    fn assert_new_worker_offer_and_traffic(lines: &[String], newest_index: usize) {
        let offer_headers = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.contains("PROVIDER") && line.contains("ON WORKER"))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let header = *offer_headers.get(1).expect("new worker offer table");
        assert_uniform(&lines[header..header + 3]);
        assert_eq!(
            lines[header + 2].split_whitespace().collect::<Vec<_>>(),
            ["anthropic", "claude-sonnet-4-6", "yes", "yes"]
        );
        assert!(lines
            .iter()
            .any(|line| line == "  Gateway traffic: none recorded for this worker yet"));
        let traffic_heading = lines
            .iter()
            .enumerate()
            .skip(newest_index)
            .find(|(_, line)| line.as_str() == "  Gateway traffic:")
            .map(|(index, _)| index)
            .expect("gateway traffic heading for new worker");
        let traffic_header = traffic_heading + 1;
        assert_uniform(&lines[traffic_header..traffic_header + 3]);
        assert_eq!(
            lines[traffic_header + 2]
                .split_whitespace()
                .collect::<Vec<_>>(),
            ["anthropic", "claude-sonnet-4-6", "15", "22.3", "87.5%", "8"]
        );
    }

    #[tokio::test]
    async fn check_streaming_end_to_end_renders_registry_offer_view() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hotkey": "hotkey",
                "status": "registered",
                "last_attestation_at": null,
                "image_compose_hash": null,
                "products": [{
                    "provider": "anthropic",
                    "model": "claude-sonnet-4-6",
                    "is_offered": true,
                    "is_eligible": true
                }]
            })))
            .mount(&server)
            .await;
        let mut entry = worker_json(
            "worker-new",
            "active",
            Some("2026-12-11T12:00:00Z"),
            None,
            None,
        );
        entry["created_at"] = serde_json::json!("2026-12-11T12:00:00Z");
        entry["supported_models"] = serde_json::json!({
            "anthropic": ["claude-sonnet-4-6"]
        });
        entry["metrics"] = serde_json::json!([{
            "provider": "anthropic",
            "model": "claude-sonnet-4-6",
            "ttft_ewma_ms": 15.4,
            "tps_ewma": 22.26,
            "success_rate": 0.875,
            "requests_total": 8
        }]);
        let mut oldest = worker_json(
            "worker-old",
            "active",
            Some("2026-12-11T11:00:00Z"),
            None,
            None,
        );
        oldest["created_at"] = serde_json::json!("2026-12-11T11:00:00Z");
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(ResponseTemplate::new(200).set_body_json(list_body(&[entry, oldest])))
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let lines = check_streaming_lines(&mut client)
            .await
            .expect("check view");
        let worker_order = ["worker-old (active)", "worker-new (active)"]
            .iter()
            .map(|worker| {
                lines
                    .iter()
                    .position(|line| line == worker)
                    .expect("worker heading")
            })
            .collect::<Vec<_>>();
        let oldest_index = worker_order
            .first()
            .copied()
            .expect("oldest worker heading");
        let newest_index = worker_order.get(1).copied().expect("newest worker heading");
        assert!(oldest_index < newest_index);
        assert_new_worker_offer_and_traffic(&lines, newest_index);
        assert!(lines
            .last()
            .is_some_and(|line| line.contains("registry's latest checks")));
    }

    #[tokio::test]
    async fn check_streaming_uses_me_error_for_non_success_me_response() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({"detail": "registry denied access"})),
            )
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let error = check_streaming_lines(&mut client)
            .await
            .expect_err("registry error should propagate");
        let message = format!("{error:#}");
        assert!(message.contains("403 Forbidden"), "{message}");
        assert!(message.contains("isn't registered on subnet"), "{message}");
        assert!(!message.contains("registry denied access"), "{message}");
    }

    #[tokio::test]
    async fn check_streaming_get_reports_expired_login_for_me_401() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let error = check_streaming_lines(&mut client)
            .await
            .expect_err("401 should stop check-streaming");
        let message = format!("{error:#}");
        assert!(
            message.contains("authentication expired — run `gmcli login` again"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn check_streaming_get_reports_expired_login_for_worker_list_401() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/miners/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hotkey": "hotkey",
                "status": "registered",
                "last_attestation_at": null,
                "image_compose_hash": null,
                "products": []
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/miners/hotkey/workers"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let mut client = RegistryClient::new(config_for(&server));
        let error = check_streaming_lines(&mut client)
            .await
            .expect_err("401 should stop check-streaming");
        let message = format!("{error:#}");
        assert!(
            message.contains("authentication expired — run `gmcli login` again"),
            "{message}"
        );
    }
}
