/// Why Phala evidence was rejected. Every variant fails closed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PhalaError {
    /// A document is not JSON, repeats an object key, or lacks a field.
    #[error("malformed {document}: {detail}")]
    Malformed {
        document: &'static str,
        detail: String,
    },
    /// The gateway report's keyset digest is not the digest of its keyset.
    #[error("workload keyset digest does not match the served keyset")]
    KeysetDigest,
    /// A `report_data` copy differs from the one the evidence binds.
    #[error("report_data mismatch: {0}")]
    ReportData(&'static str),
    /// The TDX quote failed Intel DCAP verification or the appraisal.
    #[error("TDX quote rejected: {0}")]
    Quote(String),
    /// An RTMR3 event's digest is not the hash of its fields.
    #[error("RTMR3 event {0} does not hash to its digest")]
    EventDigest(String),
    /// The replayed event log does not reproduce a quoted register.
    #[error("event log replay does not reproduce {0}")]
    Register(&'static str),
    /// The measured compose hash is not the hash of the served compose.
    #[error("measured compose hash does not match the served app compose")]
    ComposeHash,
    /// The measured compose hash is not on the allow-list.
    #[error("compose hash {0} is not on the allow-list")]
    ComposeNotAllowed(String),
    /// MRTD and RTMR0-2 match no compiled reference.
    #[error("measurements match no compiled reference: {0}")]
    Measurement(String),
    /// The CVM's key provider is not a published Phala KMS.
    #[error("key provider is not a published Phala KMS")]
    KeyProvider,
    /// A key-custody signature chain does not lead to the KMS root.
    #[error("key custody chain for role {0} does not verify to the KMS root")]
    KmsChain(String),
    /// The receipt key is not a custody-backed ed25519 key in the keyset.
    #[error("receipt key custody: {0}")]
    Custody(&'static str),
    /// The TLS key the gateway binds differs from the connection's.
    #[error("TLS SPKI mismatch: {0}")]
    TlsSpki(&'static str),
    /// The workload keyset or its evidence has expired.
    #[error("workload keyset expired")]
    KeysetExpired,
    /// The receipt signature does not verify under the attested key.
    #[error("receipt signature does not verify")]
    ReceiptSignature,
    /// A signed receipt field differs from the request.
    #[error("receipt field {0} does not match")]
    ReceiptField(&'static str),
    /// A receipt body hash differs from the bytes sent or received.
    #[error("receipt {0} body hash does not match")]
    BodyHash(&'static str),
    /// The receipt lacks exactly one verified, required upstream check.
    #[error("receipt has no single required, verified upstream check")]
    UpstreamVerified,
    /// The upstream check names another model.
    #[error("upstream verified model {0}, not the target's")]
    ModelId(String),
    /// The receipt was served too far from now.
    #[error("receipt served_at is outside the allowed skew")]
    ServedAt,
    /// The session was verified by another verifier.
    #[error("session verifier {0} is not phala-direct")]
    VerifierId(String),
    /// The session's evidence bytes do not hash to its digest.
    #[error("session evidence digest does not match its data")]
    EvidenceDigest,
    /// The session record does not hash to its id.
    #[error("session record does not hash to its id")]
    SessionId,
    /// The attested TLS key is not the session's channel binding.
    #[error("session channel binding does not match the attested TLS key")]
    ChannelBinding,
    /// The GPU evidence was not produced for the session's nonce.
    #[error("GPU evidence nonce is not the session request nonce")]
    GpuNonce,
    /// The GPU evidence does not fit the measured hardware.
    #[error("GPU evidence rejected: {0}")]
    GpuEvidence(String),
    /// NVIDIA NRAS did not appraise the GPUs as genuine.
    #[error("NVIDIA NRAS rejected the GPUs: {0}")]
    Nras(String),
    /// The receipt was served outside the session's validity window.
    #[error("receipt served outside the session window")]
    SessionWindow,
    /// The session's evidence is older than the freshness bound.
    #[error("session evidence is stale")]
    SessionStale,
    /// A compiled reference file does not parse.
    #[error("compiled reference: {0}")]
    Reference(String),
}

impl PhalaError {
    pub(crate) fn malformed(document: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::Malformed {
            document,
            detail: detail.to_string(),
        }
    }
}
