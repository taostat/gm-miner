//! Chutes discovery and signed-evidence documents, and the checks that bind a
//! discovered instance key to a TDX quote.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use dcap_qvl::quote::TDReport10;
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use x509_parser::parse_x509_certificate;
use x509_parser::public_key::PublicKey;

use crate::chutes_verify::crypto::validate_public_key;
use crate::chutes_verify::references::{self, Reference};
use crate::tee_evidence;

const MAX_INSTANCES: usize = 5;
const MAX_NONCE_LIFETIME_SECS: u64 = 75;

/// `GET /e2e/instances/{chute_id}`.
#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    pub instances: Vec<DiscoveredInstance>,
    pub nonce_expires_in: u64,
}

#[derive(Clone, Deserialize)]
pub struct DiscoveredInstance {
    pub instance_id: String,
    pub e2e_pubkey: String,
    /// The launch config a workload-binding VM release attests.
    #[serde(default)]
    pub config_id: Option<String>,
    pub nonces: Vec<String>,
}

impl std::fmt::Debug for DiscoveredInstance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiscoveredInstance")
            .field("instance_id", &self.instance_id)
            .field("nonces", &self.nonces.len())
            .finish_non_exhaustive()
    }
}

impl Discovery {
    /// Parse and validate a discovery body.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or oversized instance list, a bad nonce
    /// lifetime, a malformed key, or a duplicated instance or key.
    pub fn parse(body: &[u8]) -> Result<Self> {
        let discovery: Self = serde_json::from_slice(body).context("decode Chutes discovery")?;
        ensure!(
            (1..=MAX_INSTANCES).contains(&discovery.instances.len()),
            "Chutes discovery returned {} instances",
            discovery.instances.len()
        );
        ensure!(
            (1..=MAX_NONCE_LIFETIME_SECS).contains(&discovery.nonce_expires_in),
            "Chutes nonce lifetime {}s is outside 1..={MAX_NONCE_LIFETIME_SECS}s",
            discovery.nonce_expires_in
        );
        for (index, instance) in discovery.instances.iter().enumerate() {
            validate_public_key(&instance.e2e_pubkey)
                .with_context(|| format!("instance {}", instance.instance_id))?;
            ensure!(
                discovery.instances[..index].iter().all(|other| {
                    other.instance_id != instance.instance_id
                        && other.e2e_pubkey != instance.e2e_pubkey
                }),
                "Chutes discovery repeats instance {} or its key",
                instance.instance_id
            );
        }
        let mut nonces = std::collections::HashSet::new();
        for nonce in discovery
            .instances
            .iter()
            .flat_map(|instance| &instance.nonces)
        {
            ensure!(
                nonces.insert(nonce),
                "Chutes discovery repeats an invocation nonce"
            );
        }
        Ok(discovery)
    }

    #[must_use]
    pub fn nonce_lifetime(&self) -> Duration {
        Duration::from_secs(self.nonce_expires_in)
    }
}

/// `GET /chutes/{chute_id}/evidence?nonce=…`.
///
/// Rows are decoded one at a time, so an unreadable row refuses only its own
/// instance.
#[derive(Debug)]
pub struct EvidenceResponse<'a> {
    rows: HashMap<String, &'a RawValue>,
}

impl<'a> EvidenceResponse<'a> {
    /// Parse the response, keeping the first row served for each instance.
    ///
    /// # Errors
    ///
    /// Returns an error when the body does not decode as an `evidence` list.
    pub fn parse(body: &'a [u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Response<'a> {
            #[serde(borrow)]
            evidence: Vec<&'a RawValue>,
        }
        let response: Response = serde_json::from_slice(body).context("decode Chutes evidence")?;
        let mut rows = HashMap::new();
        for row in response.evidence {
            // A map keeps the id readable in a row whose fields repeat, so that
            // row is refused and not taken as missing.
            let Ok(fields) = serde_json::from_str::<HashMap<String, &RawValue>>(row.get()) else {
                continue;
            };
            let id = fields
                .get("instance_id")
                .map(|id| serde_json::from_str(id.get()));
            if let Some(Ok(instance_id)) = id {
                rows.entry(instance_id).or_insert(row);
            }
        }
        Ok(Self { rows })
    }

    /// The row served for `instance_id`, if any.
    ///
    /// # Errors
    ///
    /// The inner result is an error when that row does not decode.
    #[must_use]
    pub fn row(&self, instance_id: &str) -> Option<Result<EvidenceRow>> {
        self.rows
            .get(instance_id)
            .map(|row| EvidenceRow::parse(row.get()))
    }
}

#[derive(Debug)]
pub struct EvidenceRow {
    pub instance_id: Option<String>,
    pub quote: String,
    pub gpu_evidence: Vec<Value>,
    pub certificate: String,
    pub signature: Option<String>,
    pub attested_body: Option<String>,
    /// The fields below are served by VM releases that bind their workload.
    pub workload: Option<Workload>,
    pub gpu_evidence_raw: Option<String>,
    pub nvswitch_evidence_raw: Option<String>,
}

impl EvidenceRow {
    fn parse(row: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Served {
            instance_id: Option<String>,
            quote: String,
            gpu_evidence: Option<Value>,
            certificate: String,
            signature: Option<String>,
            attested_body: Option<String>,
            workload: Option<Workload>,
            gpu_evidence_raw: Option<String>,
            nvswitch_evidence_raw: Option<String>,
        }
        // serde_json's message can quote the row, so only its position is kept.
        let served: Served = serde_json::from_str(row).map_err(|error| {
            let (line, column) = (error.line(), error.column());
            anyhow::anyhow!("evidence row is malformed at line {line} column {column}")
        })?;
        let (gpu_evidence, gpu_evidence_raw) =
            served_gpus(served.gpu_evidence, served.gpu_evidence_raw)?;
        Ok(Self {
            instance_id: served.instance_id,
            quote: served.quote,
            gpu_evidence,
            certificate: served.certificate,
            signature: served.signature,
            attested_body: served.attested_body,
            workload: served.workload,
            gpu_evidence_raw,
            nvswitch_evidence_raw: served.nvswitch_evidence_raw,
        })
    }
}

/// A row's GPU evidence and the exact text it was parsed from, when served.
///
/// Chutes serves the text as `gpu_evidence_raw`, and `gpu_evidence` as either
/// the parsed list or that same text.
fn served_gpus(
    gpu_evidence: Option<Value>,
    raw: Option<String>,
) -> Result<(Vec<Value>, Option<String>)> {
    let (list, text) = match gpu_evidence {
        Some(Value::Array(list)) => (Some(list), raw),
        Some(Value::String(text)) => {
            ensure!(
                raw.as_ref().is_none_or(|raw| *raw == text),
                "gpu_evidence and gpu_evidence_raw differ"
            );
            (None, Some(text))
        }
        Some(_) => anyhow::bail!("gpu_evidence is neither a list nor a string"),
        None => (None, raw),
    };
    let Some(text) = text else {
        return Ok((list.context("evidence row has no GPU evidence")?, None));
    };
    let parsed: Vec<Value> = serde_json::from_str(&text)
        .map_err(|_| anyhow::anyhow!("GPU evidence text is not a JSON list"))?;
    ensure!(
        list.is_none_or(|list| list == parsed),
        "gpu_evidence and gpu_evidence_raw differ"
    );
    Ok((parsed, Some(text)))
}

/// What a workload-binding VM release says it runs.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Workload {
    pub image_digest: String,
    pub chute_id: String,
    pub config_id: String,
}

/// A signed workload and the exact evidence text hashed with it.
#[derive(Debug)]
pub struct SignedWorkload {
    pub workload: Workload,
    gpu_evidence: String,
    nvswitch_evidence: String,
}

/// An evidence row whose attestation-proxy signature and body checked out.
#[derive(Debug)]
pub struct SignedEvidence {
    pub quote: Vec<u8>,
    pub gpu_evidence: Vec<Value>,
    pub workload: Option<SignedWorkload>,
    pub spki_sha256: [u8; 32],
    /// The proxy certificate's `notAfter`, Unix seconds.
    pub certificate_expires: u64,
}

/// SHA-256 over the nonce hex followed by the instance key's base64 text,
/// exactly as the instance hashes them. The GPUs attest under it, and it is
/// `report_data[0..32]` for VM releases that do not bind their workload.
#[must_use]
pub fn key_binding(nonce_hex: &str, e2e_pubkey_b64: &str) -> [u8; 32] {
    Sha256::digest([nonce_hex.as_bytes(), e2e_pubkey_b64.as_bytes()].concat()).into()
}

impl SignedWorkload {
    /// `report_data[0..32]` for a VM release that binds its workload:
    /// `key_binding`, the image digest, and the SHA-256 of the chute id, the
    /// launch config id, the GPU evidence and the `NVSwitch` evidence.
    ///
    /// # Errors
    ///
    /// Returns an error when the image digest is not `sha256:` and 32 bytes of hex.
    pub fn report_binding(&self, key_binding: &[u8; 32]) -> Result<[u8; 32]> {
        let digest: [u8; 32] = self
            .workload
            .image_digest
            .strip_prefix("sha256:")
            .and_then(|digest| hex::decode(digest).ok())
            .and_then(|digest| digest.try_into().ok())
            .context("attested image digest is not a SHA-256 digest")?;
        let mut hasher = Sha256::new();
        hasher.update(key_binding);
        hasher.update(digest);
        for text in [
            &self.workload.chute_id,
            &self.workload.config_id,
            &self.gpu_evidence,
            &self.nvswitch_evidence,
        ] {
            hasher.update(Sha256::digest(text));
        }
        Ok(hasher.finalize().into())
    }

    /// Require the workload to be the chute asked for, under the launch config
    /// discovery lists for the instance.
    ///
    /// # Errors
    ///
    /// Returns an error naming the identifier that does not match.
    pub fn check_identity(&self, chute_id: &str, config_id: Option<&str>) -> Result<()> {
        ensure!(
            self.workload.chute_id == chute_id,
            "attested workload belongs to another chute"
        );
        let config_id = config_id.context("discovery lists no launch config for the instance")?;
        ensure!(
            self.workload.config_id == config_id,
            "attested workload runs another launch config"
        );
        Ok(())
    }
}

/// Verify the attestation proxy signed exactly this row for `nonce_hex`.
///
/// The row's certificate must be currently valid and hold an RSA key; its
/// PKCS#1 v1.5 SHA-256 signature must cover `attested_body`, and that body
/// must carry `nonce_hex` and the same quote, GPU evidence and workload as the row.
///
/// # Errors
///
/// Returns an error naming the first failing check.
pub fn verify_signed_row(row: &EvidenceRow, nonce_hex: &str) -> Result<SignedEvidence> {
    let certificate_der = BASE64
        .decode(&row.certificate)
        .context("decode attestation proxy certificate")?;
    let (rest, certificate) = parse_x509_certificate(&certificate_der)
        .map_err(|error| anyhow::anyhow!("parse attestation proxy certificate: {error}"))?;
    ensure!(
        rest.is_empty(),
        "attestation proxy certificate has trailing bytes"
    );
    ensure!(
        certificate.validity().is_valid(),
        "attestation proxy certificate is outside its validity period"
    );
    let Ok(PublicKey::RSA(_)) = certificate.public_key().parsed() else {
        anyhow::bail!("attestation proxy certificate does not hold an RSA key");
    };
    let signature = BASE64
        .decode(
            row.signature
                .as_deref()
                .context("evidence row is unsigned")?,
        )
        .context("decode evidence signature")?;
    let body = BASE64
        .decode(
            row.attested_body
                .as_deref()
                .context("evidence row has no attested body")?,
        )
        .context("decode attested body")?;
    UnparsedPublicKey::new(
        &RSA_PKCS1_2048_8192_SHA256,
        &certificate.public_key().subject_public_key.data,
    )
    .verify(&body, &signature)
    .map_err(|_| {
        anyhow::anyhow!("evidence signature does not verify under the proxy certificate")
    })?;
    let workload = check_attested_body(&body, row, nonce_hex)?;
    Ok(SignedEvidence {
        quote: BASE64.decode(&row.quote).context("decode TDX quote")?,
        gpu_evidence: row.gpu_evidence.clone(),
        workload,
        spki_sha256: tee_evidence::spki_sha256(&certificate_der)?,
        certificate_expires: u64::try_from(certificate.validity().not_after.timestamp())
            .context("attestation proxy certificate expires before 1970")?,
    })
}

fn check_attested_body(
    body: &[u8],
    row: &EvidenceRow,
    nonce_hex: &str,
) -> Result<Option<SignedWorkload>> {
    let body: Value = serde_json::from_slice(body).context("decode attested body")?;
    ensure!(
        body.get("nonce").and_then(Value::as_str) == Some(nonce_hex),
        "attested body carries a different nonce"
    );
    // Older sek8s proxies name the quote `tdx_quote`, newer ones `quote`;
    // every one the body carries must be the row's.
    let quotes = ["/evidence/tdx_quote", "/evidence/quote"]
        .into_iter()
        .filter_map(|pointer| body.pointer(pointer))
        .collect::<Vec<_>>();
    ensure!(
        !quotes.is_empty()
            && quotes
                .iter()
                .all(|quote| quote.as_str() == Some(row.quote.as_str())),
        "attested body carries a different TDX quote"
    );
    // Likewise `nvtrust_evidence` and `gpu_evidence`, which sek8s serialises
    // as a JSON string inside the body.
    let gpus = ["/evidence/nvtrust_evidence", "/evidence/gpu_evidence"]
        .into_iter()
        .filter_map(|pointer| body.pointer(pointer))
        .collect::<Vec<_>>();
    ensure!(!gpus.is_empty(), "attested body has no GPU evidence");
    for gpu in gpus {
        let gpu: Value = match gpu {
            Value::String(encoded) => {
                serde_json::from_str(encoded).context("decode attested GPU evidence")?
            }
            inline => inline.clone(),
        };
        ensure!(
            gpu.as_array() == Some(&row.gpu_evidence),
            "attested body carries different GPU evidence"
        );
    }
    signed_workload(&body, row)
}

fn signed_workload(body: &Value, row: &EvidenceRow) -> Result<Option<SignedWorkload>> {
    let attested = body
        .pointer("/evidence/workload")
        .filter(|workload| !workload.is_null())
        .map(Workload::deserialize)
        .transpose()
        .context("decode attested workload")?;
    ensure!(
        attested == row.workload,
        "attested body carries a different workload"
    );
    let Some(workload) = attested else {
        return Ok(None);
    };
    // report_data hashes these strings, so the signed text itself must be the row's.
    let signed_text = |pointer: &str, served: Option<&String>| {
        body.pointer(pointer)
            .and_then(Value::as_str)
            .filter(|text| Some(*text) == served.map(String::as_str))
            .map(str::to_owned)
            .with_context(|| format!("attested body and row differ in {pointer}"))
    };
    Ok(Some(SignedWorkload {
        workload,
        gpu_evidence: signed_text("/evidence/gpu_evidence", row.gpu_evidence_raw.as_ref())?,
        nvswitch_evidence: signed_text(
            "/evidence/nvswitch_evidence",
            row.nvswitch_evidence_raw.as_ref(),
        )?,
    }))
}

/// Require a verified quote to bind `nonce_hex`, `instance`'s key and the signed
/// evidence, and to come from a published VM release running `chute_id`.
///
/// Returns the matched release and the [`key_binding`] the GPUs attest under.
///
/// # Errors
///
/// Returns an error naming the first failing check.
pub fn check_quote(
    td: &TDReport10,
    signed: &SignedEvidence,
    nonce_hex: &str,
    chute_id: &str,
    instance: &DiscoveredInstance,
) -> Result<(&'static Reference, [u8; 32])> {
    let binding = key_binding(nonce_hex, &instance.e2e_pubkey);
    let report_binding = match &signed.workload {
        Some(workload) => workload.report_binding(&binding)?,
        None => binding,
    };
    // [0..32] binds our nonce to the ML-KEM key requests are encrypted to,
    // and to the workload on releases that attest one;
    // [32..64] binds the evidence certificate's key to the attested VM.
    check_report_data(&td.report_data, &report_binding, &signed.spki_sha256)?;
    let reference = references::match_td(references::published()?, td)?;
    // The measured release decides which form is required, so neither can
    // stand in for the other.
    ensure!(
        signed.workload.is_some() == reference.binds_workload,
        "VM release {} {} a workload",
        reference.version,
        if reference.binds_workload {
            "must attest"
        } else {
            "does not attest"
        }
    );
    if let Some(workload) = &signed.workload {
        workload.check_identity(chute_id, instance.config_id.as_deref())?;
    }
    Ok((reference, binding))
}

/// Require `report_data` to be `binding` in its first half and the evidence
/// certificate's key in its second. `binding` is [`key_binding`], or
/// [`SignedWorkload::report_binding`] over it for a workload-binding release.
///
/// `report_data[32..64]` binds the evidence certificate's key to the attested
/// VM; request confidentiality comes from the ML-KEM key bound, with our
/// nonce and any workload, in `report_data[0..32]`.
///
/// # Errors
///
/// Returns an error naming the half that does not match.
pub fn check_report_data(
    report_data: &[u8; 64],
    binding: &[u8; 32],
    spki_sha256: &[u8; 32],
) -> Result<()> {
    ensure!(
        report_data[..32] == binding[..],
        "TDX report_data does not bind our nonce, the instance E2E key and any workload"
    );
    ensure!(
        report_data[32..] == spki_sha256[..],
        "TDX report_data does not bind the evidence certificate key"
    );
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test fixtures fail the test")]
mod tests {
    use super::*;
    use crate::chutes_verify::crypto::tests::Instance;
    use crate::chutes_verify::references::tests::td_for;

    const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // A self-signed RSA certificate and its signature over
    // {"evidence":{"tdx_quote":"BAA=","nvtrust_evidence":"[]"},"nonce":NONCE},
    // generated offline with disposable keys.
    const CERTIFICATE: &str = "MIIDIzCCAgugAwIBAgIULMyGR+V4H2m5blpKHLWszyeGqWEwDQYJKoZIhvcNAQELBQAwITEfMB0GA1UEAwwWUzM3IHN5bnRoZXRpYyBldmlkZW5jZTAeFw0yNjA5MTcwMDMwMDJaFw0zNjA5MTQwMDMwMDJaMCExHzAdBgNVBAMMFlMzNyBzeW50aGV0aWMgZXZpZGVuY2UwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDRyMwVThA6a8+04gtytDHhPu+GP5FHNPj0OpDnAZMgkagt56DV/OSKsmCiMzavLIf9RGmyQ1FAahPz0nUWBuluR9Z1YSJn41Ql1gT1DXMAQSzql2q3DgFKIkyhhdOEmyQ9ib7HKEiQHnNbCBPvQ0T9U3r5/0mgqH7kGdJWdCVgiEBIymGcT23iWgoc4hrSqRAGKz9py96Drd2xNddG46MlmXDjX6msRk4727xcOBBFfBL5MC67xpTpJEW7oofPZ8KEMC7eeX7dzPKvIApcKTpJLsScCgz9ZTc4solSQlXkiBK/FtFkAPOt08uXoTQsnET+WPiaqNKM106+44PHz6NxAgMBAAGjUzBRMB0GA1UdDgQWBBTVY+ihXwbi8nzTLnO7I3now3huvTAfBgNVHSMEGDAWgBTVY+ihXwbi8nzTLnO7I3now3huvTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAVrpkUrKD9+tpQcqiinwfD1z3QahDsXJ8aAlBZGFOCqc/f2LetK+8Ru//ZtKW24x5uSp8rGThMa5yYoKI6JyuGQ2yWhvrjVrvWUq+onywnUVn7tseYqGeCdhgh38/katK1cMvCo9le10GoODx+64KMhswUYSujQudEhRCetwJ7VzcSS1cS3bRT1PKpO5FYchE1+oBpB8GYIevRpr3CqdgOsJ5iSpqqWg5EwdvryHeeLBdXOCBZhNMJoF9L2xrNL22xC8FWbCUW1kwpJTRbVKv5Cz1UFvHY1frLDE30cI+QObxjiGtL9BavUdjrCl0javvGe8eF6iv8h8FMcSUkH1dW";
    const SIGNATURE: &str = "ZMXN/RijJDzHwX3U+zZzDxYcZUi03BTYXVvq0GWEQklmhm1e6LlkarBxBAYp0CPYIfs2XMKGeEE5/V43GIRXZu20SxlOoRAhzMj/39Puy/TZs6cZISbmV/mUVV10JDRzsw8XTFbHrvPIBxQbIzp7IQzpPm7O6zjh4KelH0U5CppBzAc5EkFl4xZtRtvF6Eh/LyORTd2sE/nPp+ZSB933lIAs1pnBZh3L+ToZ7+/3nQ6UeIDK1vG6itaL0USPQo/MElrzQpCUoy/yNBJAkEMpXIRjLrpEttF4OsuPySWebFA/iq71pMS0c+kRhez2F7qYU/iLqCmetfEFfFjS0Csmgg==";
    const ATTESTED_BODY: &str = "eyJldmlkZW5jZSI6eyJ0ZHhfcXVvdGUiOiJCQUE9IiwibnZ0cnVzdF9ldmlkZW5jZSI6W119LCJub25jZSI6IjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYifQ==";

    fn row() -> EvidenceRow {
        EvidenceRow {
            instance_id: Some("00000000-0000-4000-8000-000000000001".to_owned()),
            quote: "BAA=".to_owned(),
            gpu_evidence: Vec::new(),
            certificate: CERTIFICATE.to_owned(),
            signature: Some(SIGNATURE.to_owned()),
            attested_body: Some(ATTESTED_BODY.to_owned()),
            workload: None,
            gpu_evidence_raw: None,
            nvswitch_evidence_raw: None,
        }
    }

    const CHUTE: &str = "08901219-159f-55a7-87cf-9d0d02744668";
    const CONFIG: &str = "00000000-0000-4000-8000-000000000002";
    const GPUS: &str = r#"[{"evidence": "Z3B1", "certificate": "Y2VydA=="}]"#;

    fn workload() -> Workload {
        Workload {
            image_digest: format!("sha256:{}", "ab".repeat(32)),
            chute_id: CHUTE.to_owned(),
            config_id: CONFIG.to_owned(),
        }
    }

    fn workload_row() -> EvidenceRow {
        EvidenceRow {
            gpu_evidence: serde_json::from_str(GPUS).unwrap(),
            workload: Some(workload()),
            gpu_evidence_raw: Some(GPUS.to_owned()),
            nvswitch_evidence_raw: Some("[]".to_owned()),
            ..row()
        }
    }

    fn workload_body() -> Value {
        serde_json::json!({
            "quote": "BAA=",
            "gpu_evidence": GPUS,
            "nvswitch_evidence": "[]",
            "workload": {
                "image_digest": format!("sha256:{}", "ab".repeat(32)),
                "chute_id": CHUTE,
                "config_id": CONFIG,
            },
        })
    }

    fn signed(workload: Workload) -> SignedWorkload {
        SignedWorkload {
            workload,
            gpu_evidence: GPUS.to_owned(),
            nvswitch_evidence: "[]".to_owned(),
        }
    }

    fn served_row(instance_id: &str, gpu_evidence: &Value, raw: &Value) -> Value {
        serde_json::json!({
            "instance_id": instance_id,
            "quote": "BAA=",
            "gpu_evidence": gpu_evidence,
            "certificate": CERTIFICATE,
            "signature": null,
            "attested_body": null,
            "workload": workload_body()["workload"],
            "gpu_evidence_raw": raw,
            "nvswitch_evidence_raw": "[]",
        })
    }

    fn response_with(rows: &[Value]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"evidence": rows})).unwrap()
    }

    fn parse_row(gpu_evidence: &Value, raw: &Value) -> Result<EvidenceRow> {
        let body = response_with(&[served_row("a", gpu_evidence, raw)]);
        EvidenceResponse::parse(&body)?.row("a").unwrap()
    }

    #[test]
    fn gpu_evidence_is_read_from_the_list_the_string_or_the_raw_text() {
        let list: Value = serde_json::from_str(GPUS).unwrap();
        for (gpu_evidence, raw) in [
            (list.clone(), GPUS.into()),
            (GPUS.into(), GPUS.into()),
            (GPUS.into(), Value::Null),
            (Value::Null, GPUS.into()),
        ] {
            let row = parse_row(&gpu_evidence, &raw).unwrap();
            assert_eq!(Some(&row.gpu_evidence), list.as_array());
            assert_eq!(row.gpu_evidence_raw.as_deref(), Some(GPUS));
            let signed = check_attested_body(&body_with(&workload_body()), &row, NONCE)
                .unwrap()
                .unwrap();
            assert_eq!(signed.gpu_evidence, GPUS);
        }
    }

    #[test]
    fn a_list_without_its_text_serves_only_releases_that_do_not_hash_it() {
        let row = parse_row(&serde_json::from_str(GPUS).unwrap(), &Value::Null).unwrap();
        assert_eq!(row.gpu_evidence_raw, None);
        assert!(check_attested_body(&body_with(&workload_body()), &row, NONCE).is_err());
        let unbound = EvidenceRow {
            workload: None,
            ..row
        };
        let body = body_with(&serde_json::json!({"quote": "BAA=", "nvtrust_evidence": GPUS}));
        assert!(check_attested_body(&body, &unbound, NONCE)
            .unwrap()
            .is_none());
    }

    #[test]
    fn disagreeing_or_missing_gpu_evidence_fails_closed() {
        let list: Value = serde_json::from_str(GPUS).unwrap();
        let respaced = GPUS.replace(": ", ":");
        for (gpu_evidence, raw) in [
            (list.clone(), "[]".into()),
            (serde_json::json!([]), GPUS.into()),
            (list, "not JSON".into()),
            (GPUS.into(), "[]".into()),
            // The same evidence, but not the same text.
            (GPUS.into(), respaced.into()),
            ("{}".into(), Value::Null),
            (serde_json::json!({}), GPUS.into()),
            (Value::Null, Value::Null),
        ] {
            assert!(
                parse_row(&gpu_evidence, &raw).is_err(),
                "{gpu_evidence} {raw}"
            );
        }
        let mut absent = served_row("a", &Value::Null, &Value::Null);
        absent.as_object_mut().unwrap().remove("gpu_evidence");
        absent.as_object_mut().unwrap().remove("gpu_evidence_raw");
        let body = response_with(&[absent]);
        let response = EvidenceResponse::parse(&body).unwrap();
        assert!(response.row("a").unwrap().is_err());
    }

    #[test]
    fn a_malformed_row_refuses_only_its_own_instance() {
        let good = |id| served_row(id, &GPUS.into(), &GPUS.into());
        let mut bad = good("bad");
        bad["workload"]["config_id"] = Value::Null;
        let mut unnamed = good("unnamed");
        unnamed["instance_id"] = 7.into();
        let body = response_with(&[
            good("first"),
            bad,
            unnamed,
            Value::Null,
            good("last"),
            good("bad"),
        ]);
        let response = EvidenceResponse::parse(&body).unwrap();
        for id in ["first", "last"] {
            response.row(id).unwrap().unwrap();
        }
        let error = response.row("bad").unwrap().unwrap_err();
        assert!(error.to_string().contains("malformed"), "{error:#}");
        assert!(response.row("unnamed").is_none());
        assert!(response.row("unlisted").is_none());
    }

    #[test]
    fn a_row_that_repeats_its_id_is_refused_and_not_missing() {
        let good = served_row("a", &GPUS.into(), &GPUS.into()).to_string();
        let repeated = good.replacen('{', r#"{"instance_id":"a","#, 1);
        let body = format!(r#"{{"evidence":[{repeated},{good}]}}"#);
        let response = EvidenceResponse::parse(body.as_bytes()).unwrap();
        let error = response.row("a").unwrap().unwrap_err();
        assert!(error.to_string().contains("malformed"), "{error:#}");
    }

    #[test]
    fn an_unreadable_response_is_an_error() {
        for body in [
            "",
            "[]",
            "{}",
            r#"{"evidence": null}"#,
            r#"{"evidence": [{]}"#,
        ] {
            assert!(EvidenceResponse::parse(body.as_bytes()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_signed_workload_is_returned_with_its_evidence_text() {
        let body = body_with(&workload_body());
        let signed = check_attested_body(&body, &workload_row(), NONCE)
            .unwrap()
            .unwrap();
        assert_eq!(signed.workload, workload());
        assert_eq!(signed.gpu_evidence, GPUS);
        assert_eq!(signed.nvswitch_evidence, "[]");
    }

    #[test]
    fn a_row_differing_from_the_signed_workload_fails_closed() {
        let respaced = GPUS.replace(": ", ":");
        let mut rows = std::iter::repeat_with(workload_row)
            .take(7)
            .collect::<Vec<_>>();
        rows[0].workload = None;
        rows[1].workload.as_mut().unwrap().image_digest = format!("sha256:{}", "cd".repeat(32));
        rows[2].workload.as_mut().unwrap().config_id = CHUTE.to_owned();
        rows[3].gpu_evidence_raw = Some(respaced);
        rows[4].gpu_evidence_raw = None;
        rows[5].nvswitch_evidence_raw = Some("[{}]".to_owned());
        rows[6].nvswitch_evidence_raw = None;
        let body = body_with(&workload_body());
        for row in rows {
            assert!(check_attested_body(&body, &row, NONCE).is_err(), "{row:?}");
        }
    }

    #[test]
    fn a_workload_the_proxy_did_not_sign_fails_closed() {
        for field in ["workload", "gpu_evidence", "nvswitch_evidence"] {
            let mut evidence = workload_body();
            evidence.as_object_mut().unwrap().remove(field);
            evidence["nvtrust_evidence"] = GPUS.into();
            let body = body_with(&evidence);
            assert!(
                check_attested_body(&body, &workload_row(), NONCE).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn every_attested_gpu_evidence_must_be_the_rows() {
        for evidence in [
            serde_json::json!({"quote": "BAA=", "gpu_evidence": "[]"}),
            serde_json::json!({"quote": "BAA=", "gpu_evidence": "[]", "nvtrust_evidence": "[]"}),
        ] {
            check_attested_body(&body_with(&evidence), &row(), NONCE).unwrap();
        }
        for evidence in [
            serde_json::json!({"quote": "BAA=", "gpu_evidence": GPUS}),
            serde_json::json!({"quote": "BAA=", "gpu_evidence": GPUS, "nvtrust_evidence": "[]"}),
            serde_json::json!({"quote": "BAA=", "gpu_evidence": "[]", "nvtrust_evidence": GPUS}),
            serde_json::json!({"quote": "BAA="}),
        ] {
            let error = check_attested_body(&body_with(&evidence), &row(), NONCE).unwrap_err();
            assert!(
                error.to_string().contains("GPU evidence"),
                "{evidence}: {error:#}"
            );
        }
    }

    #[test]
    fn report_binding_hashes_every_workload_component_in_order() {
        let mut preimage = vec![1_u8; 32];
        preimage.extend([0xab; 32]);
        for text in [CHUTE, CONFIG, GPUS, "[]"] {
            preimage.extend(Sha256::digest(text));
        }
        let expected: [u8; 32] = Sha256::digest(preimage).into();
        let binding = signed(workload()).report_binding(&[1; 32]).unwrap();
        assert_eq!(binding, expected);

        let mut others = std::iter::repeat_with(|| signed(workload()))
            .take(5)
            .collect::<Vec<_>>();
        others[0].workload.image_digest = format!("sha256:{}", "cd".repeat(32));
        others[1].workload.chute_id = CONFIG.to_owned();
        others[2].workload.config_id = CHUTE.to_owned();
        others[3].gpu_evidence = "[]".to_owned();
        others[4].nvswitch_evidence = GPUS.to_owned();
        for other in others {
            assert_ne!(other.report_binding(&[1; 32]).unwrap(), expected);
        }
        assert_ne!(
            signed(workload()).report_binding(&[2; 32]).unwrap(),
            expected
        );
    }

    #[test]
    fn a_malformed_image_digest_fails_closed() {
        for digest in [
            String::new(),
            "ab".repeat(32),
            format!("sha256:{}", "ab".repeat(31)),
            format!("sha256:{}", "zz".repeat(32)),
            format!("sha512:{}", "ab".repeat(32)),
        ] {
            let workload = Workload {
                image_digest: digest.clone(),
                ..workload()
            };
            assert!(
                signed(workload).report_binding(&[1; 32]).is_err(),
                "{digest}"
            );
        }
    }

    #[test]
    fn a_workload_for_another_chute_or_launch_config_fails_closed() {
        let signed = signed(workload());
        signed.check_identity(CHUTE, Some(CONFIG)).unwrap();
        for (chute, config, cause) in [
            (CONFIG, Some(CONFIG), "another chute"),
            (CHUTE, Some(CHUTE), "another launch config"),
            (CHUTE, None, "lists no launch config"),
        ] {
            let error = signed.check_identity(chute, config).unwrap_err();
            assert!(error.to_string().contains(cause), "{error:#}");
        }
    }

    #[test]
    fn a_row_signed_by_its_proxy_certificate_verifies() {
        let signed = verify_signed_row(&row(), NONCE).unwrap();
        assert_eq!(signed.quote, [4, 0]);
        let der = BASE64.decode(CERTIFICATE).unwrap();
        assert_eq!(signed.spki_sha256, tee_evidence::spki_sha256(&der).unwrap());
    }

    const KEY: &str = "S0VZ";
    const SPKI: [u8; 32] = [7; 32];

    fn instance(config_id: Option<&str>) -> DiscoveredInstance {
        DiscoveredInstance {
            instance_id: "instance".to_owned(),
            e2e_pubkey: KEY.to_owned(),
            config_id: config_id.map(str::to_owned),
            nonces: Vec::new(),
        }
    }

    fn evidence_for(workload: Option<Workload>) -> SignedEvidence {
        SignedEvidence {
            quote: Vec::new(),
            gpu_evidence: Vec::new(),
            workload: workload.map(signed),
            spki_sha256: SPKI,
            certificate_expires: 0,
        }
    }

    /// A quote from `release` whose guest hashed `workload`, or only the nonce and key.
    fn quote_from(release: &str, workload: Option<&Workload>) -> TDReport10 {
        let reference = references::published()
            .unwrap()
            .iter()
            .find(|reference| reference.version == release)
            .unwrap();
        let mut bound = Sha256::digest(format!("{NONCE}{KEY}")).to_vec();
        if let Some(workload) = workload {
            let mut preimage = bound;
            preimage.extend(hex::decode(&workload.image_digest["sha256:".len()..]).unwrap());
            for text in [&workload.chute_id, &workload.config_id, GPUS, "[]"] {
                preimage.extend(Sha256::digest(text));
            }
            bound = Sha256::digest(preimage).to_vec();
        }
        let mut td = td_for(reference);
        td.report_data[..32].copy_from_slice(&bound);
        td.report_data[32..].copy_from_slice(&SPKI);
        td
    }

    fn check(
        td: &TDReport10,
        workload: Option<Workload>,
        instance: &DiscoveredInstance,
    ) -> Result<(&'static Reference, [u8; 32])> {
        let signed = evidence_for(workload);
        check_quote(td, &signed, NONCE, CHUTE, instance)
    }

    #[test]
    fn a_quote_is_accepted_in_the_form_its_release_attests() {
        for (release, workload, config_id) in [
            ("1.5.0", None, None),
            ("1.5.0", None, Some(CONFIG)),
            ("1.6.0", Some(workload()), Some(CONFIG)),
            ("1.6.2", Some(workload()), Some(CONFIG)),
        ] {
            let td = quote_from(release, workload.as_ref());
            let (reference, gpu_nonce) = check(&td, workload, &instance(config_id)).unwrap();
            assert_eq!(reference.version, release);
            assert_eq!(gpu_nonce, key_binding(NONCE, KEY));
        }
    }

    #[test]
    fn a_quote_in_the_other_releases_form_fails_closed() {
        for (release, workload, cause) in [
            ("1.6.0", None, "must attest"),
            ("1.5.0", Some(workload()), "does not attest"),
        ] {
            let td = quote_from(release, workload.as_ref());
            let error = check(&td, workload, &instance(Some(CONFIG))).unwrap_err();
            assert!(error.to_string().contains(cause), "{error:#}");
        }
    }

    #[test]
    fn a_quote_for_another_chute_or_launch_config_fails_closed() {
        let other_chute = Workload {
            chute_id: CONFIG.to_owned(),
            ..workload()
        };
        let other_config = Workload {
            config_id: CHUTE.to_owned(),
            ..workload()
        };
        for (workload, config_id, cause) in [
            (other_chute, Some(CONFIG), "another chute"),
            (other_config, Some(CONFIG), "another launch config"),
            (workload(), None, "lists no launch config"),
        ] {
            let td = quote_from("1.6.0", Some(&workload));
            let error = check(&td, Some(workload), &instance(config_id)).unwrap_err();
            assert!(error.to_string().contains(cause), "{error:#}");
        }
    }

    #[test]
    fn a_quote_that_does_not_bind_the_evidence_fails_closed() {
        let instance = instance(Some(CONFIG));
        let other_image = Workload {
            image_digest: format!("sha256:{}", "cd".repeat(32)),
            ..workload()
        };
        // The workload is not hashed at all, or another one is.
        for td in [
            quote_from("1.6.0", None),
            quote_from("1.6.0", Some(&other_image)),
        ] {
            let error = check(&td, Some(workload()), &instance).unwrap_err();
            assert!(error.to_string().contains("does not bind"), "{error:#}");
        }
        for (release, workload) in [("1.5.0", None), ("1.6.0", Some(workload()))] {
            let td = quote_from(release, workload.as_ref());
            let signed = evidence_for(workload);
            let refusal = |td: &TDReport10, nonce: &str, instance: &DiscoveredInstance| {
                check_quote(td, &signed, nonce, CHUTE, instance)
                    .unwrap_err()
                    .to_string()
            };
            let rekeyed = DiscoveredInstance {
                e2e_pubkey: "T1RIRVI=".to_owned(),
                ..instance.clone()
            };
            let mut recertified = td;
            recertified.report_data[32] ^= 1;
            let mut remeasured = td;
            remeasured.rt_mr3[0] ^= 1;
            for (error, cause) in [
                (
                    refusal(&td, &NONCE.replace('0', "f"), &instance),
                    "our nonce",
                ),
                (refusal(&td, NONCE, &rekeyed), "E2E key"),
                (refusal(&recertified, NONCE, &instance), "certificate key"),
                (refusal(&remeasured, NONCE, &instance), "RTMR0-3"),
            ] {
                assert!(error.contains(cause), "{error}");
            }
        }
    }

    #[test]
    fn a_row_for_another_nonce_fails_closed() {
        let error = verify_signed_row(&row(), &NONCE.replace('0', "f")).unwrap_err();
        assert!(error.to_string().contains("nonce"), "{error:#}");
    }

    #[test]
    fn tampered_signature_body_or_quote_fails_closed() {
        let mut signature = row();
        signature.signature = Some(format!("A{}", &SIGNATURE[1..]));
        let mut body = row();
        body.attested_body = Some(format!("A{}", &ATTESTED_BODY[1..]));
        let mut quote = row();
        quote.quote = "BAE=".to_owned();
        let mut unsigned = row();
        unsigned.signature = None;
        for tampered in [signature, body, quote, unsigned] {
            assert!(verify_signed_row(&tampered, NONCE).is_err());
        }
    }

    fn body_with(evidence: &Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"evidence": evidence, "nonce": NONCE})).unwrap()
    }

    #[test]
    fn the_attested_quote_may_be_named_tdx_quote_or_quote() {
        for evidence in [
            serde_json::json!({"tdx_quote": "BAA=", "nvtrust_evidence": "[]"}),
            serde_json::json!({"quote": "BAA=", "nvtrust_evidence": "[]"}),
            serde_json::json!({"tdx_quote": "BAA=", "quote": "BAA=", "nvtrust_evidence": "[]"}),
        ] {
            check_attested_body(&body_with(&evidence), &row(), NONCE).unwrap();
        }
    }

    #[test]
    fn every_attested_quote_must_be_the_rows() {
        for evidence in [
            serde_json::json!({"quote": "BAE=", "nvtrust_evidence": "[]"}),
            serde_json::json!({"tdx_quote": "BAA=", "quote": "BAE=", "nvtrust_evidence": "[]"}),
            serde_json::json!({"tdx_quote": "BAE=", "quote": "BAA=", "nvtrust_evidence": "[]"}),
            serde_json::json!({"quote": ["BAA="], "nvtrust_evidence": "[]"}),
            serde_json::json!({"nvtrust_evidence": "[]"}),
        ] {
            let error = check_attested_body(&body_with(&evidence), &row(), NONCE).unwrap_err();
            assert!(
                error.to_string().contains("TDX quote"),
                "{evidence}: {error:#}"
            );
        }
    }

    #[test]
    fn report_data_must_bind_nonce_key_and_evidence_certificate_key() {
        let instance = Instance::new();
        let binding = key_binding(NONCE, &instance.public_b64);
        let spki = [7_u8; 32];
        let mut report_data = [0_u8; 64];
        report_data[..32].copy_from_slice(&binding);
        report_data[32..].copy_from_slice(&spki);
        check_report_data(&report_data, &binding, &spki).unwrap();

        let wrong_nonce = key_binding(&NONCE.replace('1', "2"), &instance.public_b64);
        let error = check_report_data(&report_data, &wrong_nonce, &spki).unwrap_err();
        assert!(error.to_string().contains("nonce"), "{error:#}");

        let swapped_key = key_binding(NONCE, &Instance::new().public_b64);
        assert!(check_report_data(&report_data, &swapped_key, &spki).is_err());

        let error = check_report_data(&report_data, &binding, &[8_u8; 32]).unwrap_err();
        assert!(error.to_string().contains("certificate"), "{error:#}");
    }

    #[test]
    fn key_binding_hashes_the_nonce_hex_then_the_key_text() {
        let expected: [u8; 32] = Sha256::digest(format!("{NONCE}KEY").as_bytes()).into();
        assert_eq!(key_binding(NONCE, "KEY"), expected);
    }

    #[test]
    fn discovery_rejects_repeats_bad_keys_and_bad_lifetimes() {
        let (first, second) = (Instance::new(), Instance::new());
        let entry = |id: &str, key: &str, nonces: &[&str]| serde_json::json!({"instance_id": id, "e2e_pubkey": key, "nonces": nonces});
        let body = |instances: Vec<Value>, lifetime: u64| {
            serde_json::json!({"instances": instances, "nonce_expires_in": lifetime}).to_string()
        };
        let a = |nonces: &[&str]| entry("a", &first.public_b64, nonces);
        let b = |nonces: &[&str]| entry("b", &second.public_b64, nonces);
        let good = body(vec![a(&["n1", "n2"]), b(&["n3"])], 60);
        assert_eq!(
            Discovery::parse(good.as_bytes()).unwrap().instances.len(),
            2
        );
        let mut configured = a(&["n1"]);
        configured["config_id"] = CONFIG.into();
        let parsed = Discovery::parse(body(vec![configured, b(&["n2"])], 60).as_bytes()).unwrap();
        assert_eq!(parsed.instances[0].config_id.as_deref(), Some(CONFIG));
        assert_eq!(parsed.instances[1].config_id, None);
        for bad in [
            body(vec![], 60),
            body(vec![a(&["n1"])], 0),
            body(vec![a(&["n1"])], 600),
            body(vec![entry("a", "AAAA", &["n1"])], 60),
            body(vec![a(&["n1"]), entry("b", &first.public_b64, &["n2"])], 60),
            body(vec![a(&["n1", "n1"])], 60),
            body(vec![a(&["n1"]), b(&["n1"])], 60),
        ] {
            assert!(Discovery::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
