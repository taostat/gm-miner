//! The NEAR AI Cloud attestation report: the gateway's own TDX evidence and
//! one entry per model replica able to serve the requested model.
//!
//! The gateway report must bind the live TLS key and the fresh nonce, and its
//! RTMR3 log must replay. Each model replica must bind its Ed25519 key and the
//! nonce, replay RTMR3 to a pinned app identity, launcher compose and OS image,
//! and carry a compose-manager action log quoted by the same TD. A model key is
//! used only when every listed replica that presents it passes, including its
//! GPUs. The attested gateway supplies the replica list.

use std::collections::VecDeque;

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256, Sha384};

use crate::eventlog::{extend, Register};
#[cfg(test)]
use crate::near_verify::deployment::Allowlist;
use crate::near_verify::e2ee::ModelKey;
use crate::tee_evidence::decode_hex;

/// dstack app id of the NEAR AI Cloud gateway (`cloud-api`).
const GATEWAY_APP_ID: &str = "f550fdfb4eb8ad787c1bcd423f091cbb4a4431ae";
/// dstack app id shared by NEAR's compose-manager model launchers.
const MODEL_APP_ID: &str = "2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b";
/// Reviewed model launcher `app_compose` hashes (MRCONFIGID).
const MODEL_LAUNCHER_COMPOSES: [&str; 5] = [
    "d7871cce53c04f1ceae14ec277e2c33b83d275ce0ee8158bac3362113d67f19b",
    "e4b83d924284eece9b972d8e18bd88dac4dd529031b00311ef5044eaa60ba8d9",
    "32e60a8437f1b78d3e1624020dabe28282308e6bdcdc2b4f60da681357db10fc",
    "13c4fa81a54fa5744f004aa82ee8ce299deb45f0fdc25dac138db2f741930905",
    "696db829bee32cb4d8af4625edfefe2c37a880932a848849888997eb12a5f994",
];

/// A dstack OS image as it measures into a TD: its RTMR3 `os-image-hash`
/// event and the firmware, kernel and initrd registers it boots with.
/// RTMR0 is left out: it measures the VM's hardware shape, not its software.
struct MeasuredImage {
    os_image_hash: &'static str,
    mrtd: &'static str,
    rtmr1: &'static str,
    rtmr2: &'static str,
}

const MODEL_IMAGES: [MeasuredImage; 2] = [
    MeasuredImage {
        os_image_hash: "3bb7d262416f47db06855d7b7cf7d380538747206014b3c0adcddfef9b7c4ef2",
        mrtd: "e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db6\
               63fdf96563b913e9e2471906b26f7aae",
        rtmr1: "786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af2\
                3117b6248024d0b186aceabebf6f86ec",
        rtmr2: "41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad938\
                98a3b4d3ffb9a433f406b986d4f4f291",
    },
    MeasuredImage {
        os_image_hash: "91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829",
        mrtd: "df4d77c857de652bd0fafa343a2026b51071ee03773d076d283abf1a7d36ff91\
               ffa279ee4a617ac664f7e2a2c8d5891b",
        rtmr1: "4ae609807c765916a31d724786ed74bcb97e168a9d937b04936aeef2015c907e\
                ba5ac352c6bcd749c246fd62ffb659ec",
        rtmr2: "bd67ab7554dc27ab03a077bc1447a1a67d0624ff547c4c809a8626f12d6a8971\
                2f8ec60e781e99b98208574065d21a71",
    },
];

const DSTACK_RUNTIME_EVENT: u32 = 0x0800_0001;
/// The identity events dstack records in RTMR3, each once and in this order.
const IDENTITY_EVENTS: [&str; 5] = [
    "app-id",
    "compose-hash",
    "instance-id",
    "os-image-hash",
    "key-provider",
];
const REPLICA_REPORT_KEY_EVENT: &str = "nearai-replica-report-key-v1";
/// Each quote contributes its live register and up to 64 recent key transitions.
/// This bounds the joint search at 65 × 65 register pairs per replica.
const MAX_KEY_PREFIXES: usize = 64;
/// NEAR's dstack KMS root public key (DER SPKI). The KMS derives each app's
/// keys, including the model key.
const NEAR_KMS_ROOT: &str = "3059301306072a8648ce3d020106082a8648ce3d03010703420004394aaed2c745e6\
                             a457cb835f7f47423f57ff3ead71b92abff6bdc14d905b319f2e13961b42c50740da\
                             e4498d9c51dd7a2e227660c9e5c504083cda06b6c11682";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyProvider {
    name: String,
    id: String,
}

/// The replicas stay raw until a key refresh needs them. NEAR omits the list
/// when it is empty, as in a gateway-only report.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
pub struct Report {
    pub gateway_attestation: GatewayAttestation,
    #[cfg_attr(test, serde(skip_serializing_if = "Option::is_none"))]
    pub model_attestations: Option<Box<RawValue>>,
}

/// A replica entry and the key it presents; an incomplete entry fails only
/// that key.
pub type Presented = (String, Result<ModelAttestation>);

/// Decode a report's model replica entries, each against its presented key.
///
/// # Errors
///
/// Returns an error when the report lists no replicas, or when an entry is not
/// an object presenting a 32-byte hex key it could be attributed to.
pub fn replicas(raw: Option<&RawValue>) -> Result<Vec<Presented>> {
    let raw = raw.context("NEAR attestation report lists no model replica")?;
    let entries: Vec<Map<String, Value>> =
        serde_json::from_str(raw.get()).context("decode NEAR model replicas")?;
    let mut presented = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let key = entry
            .get("signing_public_key")
            .and_then(Value::as_str)
            .with_context(|| format!("NEAR replica {index} presents no signing key"))?
            .to_owned();
        decode_hex::<32>(&key, "replica signing key")
            .with_context(|| format!("NEAR replica {index} presents an unreadable key"))?;
        let replica = serde_json::from_value(Value::Object(entry))
            .with_context(|| format!("decode NEAR replica {index} presenting {key}"));
        presented.push((key, replica));
    }
    Ok(presented)
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
pub struct GatewayAttestation {
    pub signing_address: String,
    pub signing_algo: String,
    pub intel_quote: String,
    pub event_log: EventLog,
    pub request_nonce: String,
    pub info: Info,
    pub tls_cert_fingerprint: String,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
pub struct ModelAttestation {
    pub model_name: String,
    pub signing_address: String,
    pub signing_algo: String,
    pub signing_public_key: String,
    pub request_nonce: String,
    pub intel_quote: String,
    pub nvidia_payload: String,
    pub event_log: EventLog,
    pub info: Info,
    pub tls_cert_fingerprint: String,
    pub compose_manager_attestation: ComposeManagerAttestation,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
pub struct Info {
    pub instance_id: String,
    pub tcb_info: Value,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
pub struct ComposeManagerAttestation {
    pub actions: Vec<Value>,
    pub actions_hash: String,
    pub nonce: String,
    pub quote: String,
    pub event_log: EventLog,
    pub report_data: Option<String>,
}

/// A dstack event log, served either inline or as a JSON string.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
#[serde(untagged)]
pub enum EventLog {
    Entries(Vec<EventEntry>),
    Json(String),
}

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize, Clone))]
pub struct EventEntry {
    pub imr: u32,
    #[serde(default)]
    pub event_type: u32,
    pub digest: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub event_payload: String,
}

/// The TD report fields of a quote whose signature chain and TCB were appraised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuoteFields {
    pub report_data: [u8; 64],
    pub mr_config_id: [u8; 48],
    pub mr_td: [u8; 48],
    pub rt_mr: [[u8; 48]; 4],
}

#[cfg(test)]
impl Default for QuoteFields {
    fn default() -> Self {
        Self {
            report_data: [0; 64],
            mr_config_id: [0; 48],
            mr_td: [0; 48],
            rt_mr: [[0; 48]; 4],
        }
    }
}

impl QuoteFields {
    #[must_use]
    pub fn from_td_report(report: &dcap_qvl::quote::TDReport10) -> Self {
        Self {
            report_data: report.report_data,
            mr_config_id: report.mr_config_id,
            mr_td: report.mr_td,
            rt_mr: [report.rt_mr0, report.rt_mr1, report.rt_mr2, report.rt_mr3],
        }
    }
}

/// What RTMR3 replay authenticates about a TD's runtime.
#[derive(Debug, Default, PartialEq, Eq)]
struct RuntimeEvents {
    app_id: Option<String>,
    compose_hash: Option<String>,
    instance_id: Option<String>,
    os_image_hash: Option<String>,
}

#[derive(Debug, Default)]
struct Rtmr3Replay {
    runtime: RuntimeEvents,
    replica_key_prefixes: VecDeque<Register>,
}

#[derive(Debug)]
#[cfg_attr(test, derive(Default))]
pub(super) struct Measured {
    pub(super) quote: QuoteFields,
    key_prefixes: VecDeque<Register>,
}

impl Measured {
    pub(super) fn candidates(&self) -> impl Iterator<Item = &Register> {
        std::iter::once(&self.quote.rt_mr[3]).chain(self.key_prefixes.iter())
    }
}

#[derive(Debug)]
#[cfg_attr(test, derive(Default))]
pub(super) struct BootEvidence {
    pub(super) model: Measured,
    pub(super) manager: Measured,
}

impl BootEvidence {
    pub(super) fn boot(&self) -> String {
        super::checkpoint::boot(&self.model.quote, &self.manager.quote)
    }

    pub(super) fn boots(&self) -> impl Iterator<Item = String> + '_ {
        self.model.candidates().flat_map(move |model_rtmr3| {
            self.manager.candidates().map(move |manager_rtmr3| {
                super::checkpoint::boot_digest(
                    &self.model.quote,
                    model_rtmr3,
                    &self.manager.quote,
                    manager_rtmr3,
                )
            })
        })
    }
}

/// One model replica that passed every check except its GPU appraisal.
#[derive(Debug)]
pub struct VerifiedReplica {
    pub key: ModelKey,
    pub instance_id: String,
    pub compose_hash: String,
    /// The reviewed version that deployed the model's key-holding proxy.
    pub deployed: String,
    /// Unix second the earliest evidence behind it expires; the caller
    /// narrows it as it appraises collateral and GPU evidence.
    pub expires_at: u64,
    pub(super) boot_evidence: BootEvidence,
}

/// Check the gateway evidence against the live TLS key and the fresh nonce.
///
/// # Errors
///
/// Returns an error naming the first failing check.
pub fn verify_gateway(
    gateway: &GatewayAttestation,
    quote: &QuoteFields,
    nonce: &[u8; 32],
    live_spki: &[u8; 32],
) -> Result<()> {
    ensure!(
        gateway.signing_algo == "ed25519",
        "NEAR gateway attestation is not for its ed25519 key"
    );
    require_nonce(&gateway.request_nonce, nonce, "NEAR gateway attestation")?;
    let attested_spki = decode_hex(&gateway.tls_cert_fingerprint, "gateway TLS fingerprint")?;
    ensure!(
        attested_spki == *live_spki,
        "live NEAR gateway TLS key does not match the attested fingerprint"
    );
    let signing_key = decode_hex(&gateway.signing_address, "gateway signing key")?;
    let td = Td {
        quote,
        signing_key: &signing_key,
        tls_spki: live_spki,
        info: &gateway.info,
        event_log: &gateway.event_log,
    };
    // NEAR re-registers the gateway compose often and E2EE v4 keeps content out of its reach, so
    // only the model key holder is checked against the reviewed allow-list.
    let (replay, _compose_hash) = verify_td(&td, nonce).context("NEAR gateway")?;
    let events = &replay.runtime;
    ensure!(
        events.app_id.as_deref() == Some(GATEWAY_APP_ID),
        "NEAR gateway app id is not {GATEWAY_APP_ID}"
    );
    Ok(())
}

fn replica_key(replica: &ModelAttestation, model: &str, pinned_key: &str) -> Result<ModelKey> {
    ensure!(
        replica.model_name == model,
        "replica attests model {:?}, not {model}",
        replica.model_name
    );
    ensure!(
        replica.signing_algo == "ed25519"
            && replica
                .signing_address
                .eq_ignore_ascii_case(&replica.signing_public_key),
        "replica does not attest one ed25519 signing key"
    );
    let key_bytes = decode_hex(&replica.signing_public_key, "model signing key")?;
    let key = ModelKey::from_bytes(key_bytes)?;
    ensure!(
        key.hex() == pinned_key,
        "replica key {} is not NEAR's key for {model}",
        key.hex()
    );
    Ok(key)
}

pub(super) fn verify_identity(
    replica: &ModelAttestation,
    model: &str,
    pinned_key: &str,
    nonce: &[u8; 32],
    quote: &QuoteFields,
    manager_quote: &QuoteFields,
) -> Result<VerifiedReplica> {
    let key = replica_key(replica, model, pinned_key)?;
    let key_bytes = key.ed25519();
    require_nonce(&replica.request_nonce, nonce, "replica attestation")?;
    let tls = decode_hex(&replica.tls_cert_fingerprint, "replica TLS fingerprint")?;
    let td = Td {
        quote,
        signing_key: &key_bytes,
        tls_spki: &tls,
        info: &replica.info,
        event_log: &replica.event_log,
    };
    let (replay, compose_hash) = verify_td(&td, nonce).context("replica")?;
    let events = &replay.runtime;
    ensure!(
        events.app_id.as_deref() == Some(MODEL_APP_ID),
        "replica app id is not the NEAR model launcher {MODEL_APP_ID}"
    );
    ensure!(
        MODEL_LAUNCHER_COMPOSES.contains(&compose_hash.as_str()),
        "replica launcher compose {compose_hash} is not reviewed"
    );
    require_image(events, quote)?;
    let instance_id = events
        .instance_id
        .as_deref()
        .context("replica RTMR3 records no instance id")?;
    ensure!(
        replica.info.instance_id.eq_ignore_ascii_case(instance_id),
        "replica reports instance {}, but RTMR3 records {instance_id}",
        replica.info.instance_id
    );
    let manager_replay = verify_compose_manager(
        &replica.compose_manager_attestation,
        nonce,
        (quote, events),
        manager_quote,
    )
    .context("replica compose-manager attestation")?;
    Ok(VerifiedReplica {
        key,
        instance_id: instance_id.to_owned(),
        compose_hash,
        deployed: String::new(),
        expires_at: u64::MAX,
        boot_evidence: BootEvidence {
            model: Measured {
                quote: *quote,
                key_prefixes: replay.replica_key_prefixes,
            },
            manager: Measured {
                quote: *manager_quote,
                key_prefixes: manager_replay.replica_key_prefixes,
            },
        },
    })
}

/// The NRAS v4 request for a replica's GPU evidence, and its GPU count.
///
/// # Errors
///
/// Returns an error when the evidence is malformed or not bound to `nonce`.
pub fn gpu_request(replica: &ModelAttestation, nonce: &[u8; 32]) -> Result<(Value, usize)> {
    let payload: Value =
        serde_json::from_str(&replica.nvidia_payload).context("decode NVIDIA evidence")?;
    let reported = payload
        .get("nonce")
        .and_then(Value::as_str)
        .context("NVIDIA evidence has no nonce")?;
    require_nonce(reported, nonce, "NVIDIA evidence")?;
    let nonce_hex = hex::encode(nonce);
    let arch = payload
        .get("arch")
        .and_then(Value::as_str)
        .context("NVIDIA evidence names no architecture")?;
    let evidence = payload
        .get("evidence_list")
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty())
        .context("NVIDIA evidence lists no GPU")?;
    let request = crate::tee_evidence::nras::v4_request(evidence, &nonce_hex, arch)?;
    Ok((request, evidence.len()))
}

pub(super) fn presents_pinned(presented: &str, pinned: &str) -> bool {
    presented
        .strip_prefix("0x")
        .unwrap_or(presented)
        .eq_ignore_ascii_case(pinned)
}

/// The model's pinned key, if at least one listed replica presents it and
/// every listed replica presenting it passed. Returns it with the earliest
/// evidence expiry among those replicas. A replica presenting another key
/// fails only itself.
///
/// # Errors
///
/// Returns an error when the pinned key does not qualify.
pub fn select_key(
    outcomes: &[(String, Result<VerifiedReplica>)],
    pinned: &str,
) -> Result<(ModelKey, u64)> {
    let mut key = None;
    let mut expires_at = u64::MAX;
    let mut pinned_failed = false;
    let mut failures = Vec::new();
    for (presented, outcome) in outcomes {
        match outcome {
            Ok(replica) => {
                key = Some(replica.key);
                expires_at = expires_at.min(replica.expires_at);
            }
            Err(error) => {
                pinned_failed |= presents_pinned(presented, pinned);
                failures.push(format!("{error:#}"));
            }
        }
    }
    if outcomes.is_empty() {
        bail!("NEAR attestation report lists no model replica");
    }
    match key {
        Some(key) if !pinned_failed => Ok((key, expires_at)),
        _ => bail!(
            "NEAR model key {pinned} did not pass on every replica presenting it: {}",
            failures.join("; ")
        ),
    }
}

fn verify_manager_actions(
    manager: &ComposeManagerAttestation,
    nonce: &[u8; 32],
    manager_quote: &QuoteFields,
) -> Result<()> {
    require_nonce(&manager.nonce, nonce, "compose-manager attestation")?;
    let actions_hash: [u8; 32] = Sha256::digest(canonical_json(&manager.actions)?).into();
    ensure!(
        decode_hex::<32>(&manager.actions_hash, "actions hash")? == actions_hash,
        "compose-manager actions do not hash to the reported actions_hash"
    );
    ensure!(
        manager_quote.report_data[..32] == actions_hash
            && manager_quote.report_data[32..] == *nonce,
        "compose-manager quote does not bind its actions and the fresh nonce"
    );
    if let Some(reported) = &manager.report_data {
        ensure!(
            decode_hex::<64>(reported, "compose-manager report_data")? == manager_quote.report_data,
            "compose-manager report_data differs from its quote"
        );
    }
    Ok(())
}

fn verify_compose_manager(
    manager: &ComposeManagerAttestation,
    nonce: &[u8; 32],
    (replica_quote, replica_events): (&QuoteFields, &RuntimeEvents),
    manager_quote: &QuoteFields,
) -> Result<Rtmr3Replay> {
    verify_manager_actions(manager, nonce, manager_quote)?;
    ensure!(
        manager_quote.mr_config_id == replica_quote.mr_config_id
            && manager_quote.mr_td == replica_quote.mr_td
            && manager_quote.rt_mr[..3] == replica_quote.rt_mr[..3],
        "compose-manager quote is not from the replica's TD"
    );
    let replay = replay_rtmr3(&manager.event_log, &manager_quote.rt_mr[3])
        .context("compose-manager RTMR3")?;
    ensure!(
        replay.runtime.instance_id == replica_events.instance_id,
        "compose-manager RTMR3 records another instance than the replica"
    );
    ensure!(
        &replay.runtime == replica_events,
        "compose-manager and replica runtime identities differ"
    );
    Ok(replay)
}

fn require_nonce(reported: &str, nonce: &[u8; 32], what: &str) -> Result<()> {
    ensure!(
        decode_hex::<32>(reported, what).ok().as_ref() == Some(nonce),
        "{what} nonce is stale or mismatched"
    );
    Ok(())
}

/// One TD's quote with the evidence that explains it.
struct Td<'a> {
    quote: &'a QuoteFields,
    signing_key: &'a [u8; 32],
    tls_spki: &'a [u8; 32],
    info: &'a Info,
    event_log: &'a EventLog,
}

/// Bind the TD's key, TLS key and nonce, replay RTMR3, and match its compose
/// to MRCONFIGID. Returns the verified RTMR3 replay and the compose hash.
fn verify_td(td: &Td<'_>, nonce: &[u8; 32]) -> Result<(Rtmr3Replay, String)> {
    require_report_data(td.quote, td.signing_key, td.tls_spki, nonce).context("report_data")?;
    let app_compose = app_compose(td.info)?;
    let replay = replay_rtmr3(td.event_log, &td.quote.rt_mr[3]).context("RTMR3")?;
    let compose_hash = require_compose(&replay.runtime, &app_compose, &td.quote.mr_config_id)
        .context("compose")?;
    Ok((replay, compose_hash))
}

fn require_report_data(
    quote: &QuoteFields,
    signing_key: &[u8; 32],
    tls_spki: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<()> {
    let mut binding = Sha256::new();
    binding.update(signing_key);
    binding.update(tls_spki);
    let binding: [u8; 32] = binding.finalize().into();
    ensure!(
        quote.report_data[..32] == binding && quote.report_data[32..] == *nonce,
        "TDX report_data does not bind the signing key, TLS key and fresh nonce"
    );
    Ok(())
}

fn app_compose(info: &Info) -> Result<String> {
    let tcb_info = match &info.tcb_info {
        Value::Object(_) => info.tcb_info.clone(),
        Value::String(encoded) => serde_json::from_str(encoded).context("decode TCB info")?,
        _ => bail!("TCB info has an invalid shape"),
    };
    let compose = tcb_info
        .get("app_compose")
        .and_then(Value::as_str)
        .filter(|compose| !compose.trim().is_empty())
        .context("attestation has no app_compose")?;
    Ok(compose.to_owned())
}

/// `MRCONFIGID = 0x01 || sha256(app_compose) || 0^15`, and RTMR3 must record
/// the same compose hash. Returns it in hex.
fn require_compose(
    events: &RuntimeEvents,
    app_compose: &str,
    mr_config_id: &[u8; 48],
) -> Result<String> {
    let compose_hash: [u8; 32] = Sha256::digest(app_compose.as_bytes()).into();
    ensure!(
        mr_config_id[0] == 1
            && mr_config_id[1..33] == compose_hash
            && mr_config_id[33..].iter().all(|byte| *byte == 0),
        "app_compose does not match the quoted MRCONFIGID"
    );
    let compose_hex = hex::encode(compose_hash);
    ensure!(
        events.compose_hash.as_deref() == Some(compose_hex.as_str()),
        "RTMR3 does not record the attested compose hash"
    );
    Ok(compose_hex)
}

fn require_image(events: &RuntimeEvents, quote: &QuoteFields) -> Result<()> {
    let os_image_hash = events
        .os_image_hash
        .as_deref()
        .context("RTMR3 records no OS image")?;
    let image = MODEL_IMAGES
        .iter()
        .find(|image| image.os_image_hash == os_image_hash)
        .with_context(|| format!("replica OS image {os_image_hash} is not reviewed"))?;
    ensure!(
        hex::encode(quote.mr_td) == image.mrtd
            && hex::encode(quote.rt_mr[1]) == image.rtmr1
            && hex::encode(quote.rt_mr[2]) == image.rtmr2,
        "replica MRTD/RTMR1/RTMR2 do not match OS image {os_image_hash}"
    );
    Ok(())
}

/// Replay RTMR3 from a dstack event log, recomputing every runtime event's
/// digest from its name and payload rather than trusting the stated digest.
fn replay_rtmr3(log: &EventLog, quoted: &Register) -> Result<Rtmr3Replay> {
    let parsed;
    let entries = match log {
        EventLog::Entries(entries) => entries,
        EventLog::Json(json) => {
            parsed = serde_json::from_str::<Vec<EventEntry>>(json).context("decode event log")?;
            &parsed
        }
    };
    let mut register: Register = [0; 48];
    let mut replay = Rtmr3Replay::default();
    let mut identities = 0_usize;
    let mut count = 0_usize;
    for entry in entries.iter().filter(|entry| entry.imr == 3) {
        let digest = event_digest(entry)?;
        // Replay the full log and retain the most recent pre-key registers first.
        if entry.event == REPLICA_REPORT_KEY_EVENT {
            if replay.replica_key_prefixes.len() == MAX_KEY_PREFIXES {
                replay.replica_key_prefixes.pop_back();
            }
            replay.replica_key_prefixes.push_front(register);
        } else {
            replay.replica_key_prefixes.clear();
        }
        extend(&mut register, &digest);
        count += 1;
        let Some(position) = IDENTITY_EVENTS.iter().position(|name| *name == entry.event) else {
            continue;
        };
        ensure!(
            position == identities,
            "RTMR3 records {} twice or out of order",
            entry.event
        );
        identities += 1;
        replay.runtime.record(position, entry)?;
    }
    ensure!(count > 0, "event log has no RTMR3 events");
    if let Some(missing) = IDENTITY_EVENTS.get(identities) {
        bail!("RTMR3 does not record {missing}");
    }
    ensure!(
        register == *quoted,
        "event log does not replay to the quoted RTMR3"
    );
    Ok(replay)
}

impl RuntimeEvents {
    fn record(&mut self, position: usize, entry: &EventEntry) -> Result<()> {
        let slot = match position {
            0 => &mut self.app_id,
            1 => &mut self.compose_hash,
            2 => &mut self.instance_id,
            3 => &mut self.os_image_hash,
            _ => {
                require_near_kms(&entry.event_payload)?;
                return Ok(());
            }
        };
        *slot = Some(entry.event_payload.to_ascii_lowercase());
        Ok(())
    }
}

fn require_near_kms(payload: &str) -> Result<()> {
    let bytes = hex::decode(payload).context("key-provider payload is not hex")?;
    let provider: KeyProvider =
        serde_json::from_slice(&bytes).context("key-provider payload is not dstack's shape")?;
    ensure!(
        provider.name == "kms" && provider.id.eq_ignore_ascii_case(NEAR_KMS_ROOT),
        "TD keys come from key provider {} {}, not NEAR's KMS",
        provider.name,
        provider.id
    );
    Ok(())
}

// The dstack runtime event format binds each name and payload to RTMR3.
fn event_digest(entry: &EventEntry) -> Result<Register> {
    ensure!(
        entry.event_type == DSTACK_RUNTIME_EVENT,
        "RTMR3 event {:?} has unsupported type {:#x}",
        entry.event,
        entry.event_type
    );
    let payload = hex::decode(&entry.event_payload).context("runtime event payload is not hex")?;
    let mut hasher = Sha384::new();
    hasher.update(DSTACK_RUNTIME_EVENT.to_le_bytes());
    hasher.update(b":");
    hasher.update(entry.event.as_bytes());
    hasher.update(b":");
    hasher.update(&payload);
    let digest: Register = hasher.finalize().into();
    if !entry.digest.is_empty() {
        ensure!(
            decode_hex::<48>(&entry.digest, "event digest").ok() == Some(digest),
            "runtime event {} digest does not match its payload",
            entry.event
        );
    }
    Ok(digest)
}

/// Compact JSON with every object's keys sorted, as compose-manager hashes it.
pub(super) fn canonical_json(actions: &[Value]) -> Result<Vec<u8>> {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for key in keys {
                    out.insert(key.clone(), sorted(&map[key]));
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    let sorted = Value::Array(actions.iter().map(sorted).collect());
    serde_json::to_vec(&sorted).context("encode compose-manager actions")
}

#[cfg(test)]
pub(crate) mod tests;
