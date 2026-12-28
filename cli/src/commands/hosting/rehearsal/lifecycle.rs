use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};

use super::Intent;
use gm_miner_cli::hippius::{confirms_region, Allocation, Runtime};

#[derive(Default, Deserialize, Serialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Stage {
    #[default]
    Linked,
    AwaitingSecrets {
        previous: Option<Guest>,
    },
    Provisioned {
        guest: Guest,
        after_reboot: bool,
    },
    Streaming {
        guest: Guest,
    },
    RebootUncertain {
        guest: Guest,
    },
    RecoveredStream,
    DeleteUncertain,
    VmDecommissioned,
    Released,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Guest {
    manifest_sha256: String,
    spki_sha256: String,
    token_id: String,
    #[serde(default)]
    local_h2: bool,
}

// Normalized pilot fixtures, never a live verifier or a source of credentials.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Event {
    Runtime(Runtime),
    Provision { verdict: Verdict, push: Push },
    Stream { verdict: Verdict, response: Probe },
    RebootTimeout { vm_id: String },
    VmStatus(VmStatus),
    Release(Allocation),
}

#[derive(Deserialize)]
pub(super) struct VmStatus {
    vm_id: String,
    status: String,
    placed_region: Option<String>,
    region: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Verdict {
    vm_id: String,
    compose_sha256: String,
    manifest_trust: String,
    manifest_sha256: String,
    nonce_source: String,
    nonce_hex: String,
    spki_source: String,
    spki_sha256: String,
    channel_bound: bool,
    spki_bound: bool,
    state: String,
    foreign: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Push {
    vm_id: String,
    compose_sha256: String,
    spki_sha256: String,
    secrets_pushed: usize,
    status: String,
    token_id: String,
    #[serde(default)]
    local_h2: bool,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Probe {
    Http1 {
        peer_spki_sha256: String,
        token_id: String,
        status: u16,
        chunks: usize,
        stream_span_ms: u64,
        done: bool,
    },
    LocalH2 {
        peer_spki_sha256: String,
        token_id: String,
        backend: String,
        tls: String,
        alpn: String,
        concurrent_streams: [u32; 3],
        cancelled: u32,
        completed: [u32; 3],
        reused: u32,
        rejections: [u16; 2],
    },
}

impl Probe {
    fn matches(&self, guest: &Guest) -> bool {
        let (peer, token) = match self {
            Self::Http1 {
                peer_spki_sha256,
                token_id,
                status: 200,
                chunks: 3,
                stream_span_ms: 500..,
                done: true,
            } if !guest.local_h2 => (peer_spki_sha256, token_id),
            // Two negative controls consume streams 1 and 3 on the lab's single connection.
            Self::LocalH2 {
                peer_spki_sha256,
                token_id,
                backend,
                tls,
                alpn,
                concurrent_streams: [5, 7, 9],
                cancelled: 5,
                completed: [7, 9, 11],
                reused: 11,
                rejections: [401, 421],
            } if guest.local_h2 && backend == "miner" && tls == "TLSv1.3" && alpn == "h2" => {
                (peer_spki_sha256, token_id)
            }
            _ => return false,
        };
        *peer == guest.spki_sha256 && *token == guest.token_id
    }
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && value.bytes().any(|c| c != b'0')
}

impl Verdict {
    fn verify(&self, intent: &Intent, vm: &str, challenge: &str, state: &str) -> Result<()> {
        ensure!(
            self.vm_id == vm
                && self.compose_sha256 == intent.compose_sha256
                && matches!(self.manifest_trust.as_str(), "index" | "pinned")
                && digest(&self.manifest_sha256)
                && self.nonce_source == "fresh"
                && digest(&self.nonce_hex)
                && self.nonce_hex == challenge
                && self.spki_source == "handshake"
                && digest(&self.spki_sha256)
                && self.channel_bound
                && self.spki_bound
                && self.state == state
                && self.foreign == 0,
            "Expected fresh channel-bound guest evidence for the tracked VM and Compose"
        );
        Ok(())
    }
}

impl Stage {
    pub(super) fn status(&self) -> &'static str {
        match self {
            Self::Linked => "Previously recovered. Awaiting a simulated runtime observation.",
            Self::AwaitingSecrets { .. } => "Awaiting secrets. Fresh guest verification required.",
            Self::Provisioned { .. } => {
                "Simulated owner provisioning confirmed. Verify a fresh stream."
            }
            Self::Streaming { .. } => {
                "Initial simulated stream verified. Ready to rehearse reboot."
            }
            Self::RebootUncertain { .. } => {
                "Reboot outcome unknown. Do not retry. Check for awaiting-secrets."
            }
            Self::RecoveredStream => {
                "Simulated recovery verified with a rotated guest key and fresh token."
            }
            Self::DeleteUncertain => {
                "Simulated delete outcome unknown. Do not retry. Check VM decommissioning."
            }
            Self::VmDecommissioned => {
                "Simulated VM decommissioned. IPv4 release still unconfirmed."
            }
            Self::Released => {
                "Simulated VM decommissioned and IPv4 release independently confirmed."
            }
        }
    }

    pub(super) fn after_delete(&self) -> bool {
        matches!(
            self,
            Self::DeleteUncertain | Self::VmDecommissioned | Self::Released
        )
    }

    pub(super) fn advance(
        self,
        event: &Event,
        intent: &Intent,
        vm: &str,
        challenge: &str,
        secret_names: &[String],
    ) -> Result<Self> {
        match (self, event) {
            (stage @ (Self::Linked | Self::RebootUncertain { .. }), Event::Runtime(runtime)) => {
                runtime.check(vm, &intent.compose_sha256)?;
                match runtime.evidence_state.as_str() {
                    "awaiting-secrets" => (),
                    "starting" | "running" => return Ok(stage),
                    _ => bail!(
                        "Expected awaiting-secrets on the same VM and Compose. Do not retry reboot"
                    ),
                }
                let previous = if let Self::RebootUncertain { guest } = stage {
                    Some(guest)
                } else {
                    None
                };
                Ok(Self::AwaitingSecrets { previous })
            }
            (Self::AwaitingSecrets { previous }, Event::Provision { verdict, push }) => {
                verdict.verify(intent, vm, challenge, "awaiting-secrets")?;
                ensure!(
                    push.vm_id == vm
                        && push.compose_sha256 == intent.compose_sha256
                        && push.spki_sha256 == verdict.spki_sha256
                        && push.status == "running"
                        && push.secrets_pushed == secret_names.len()
                        && push.token_id == challenge
                        && (!push.local_h2
                            || (intent.network == "testnet"
                                && secret_names == ["GM_NODE_SECRET", "OPENAI_API_KEY"])),
                    "Owner provisioning does not match the verified guest and prepared plan"
                );
                ensure!(
                    previous
                        .as_ref()
                        .is_none_or(|first| first.manifest_sha256 == verdict.manifest_sha256
                            && first.spki_sha256 != verdict.spki_sha256
                            && first.token_id != push.token_id
                            && first.local_h2 == push.local_h2),
                    "Recovery requires an unchanged manifest, rotated guest key, fresh token and same probe"
                );
                Ok(Self::Provisioned {
                    guest: Guest {
                        manifest_sha256: verdict.manifest_sha256.clone(),
                        spki_sha256: verdict.spki_sha256.clone(),
                        token_id: push.token_id.clone(),
                        local_h2: push.local_h2,
                    },
                    after_reboot: previous.is_some(),
                })
            }
            (
                Self::Provisioned {
                    guest,
                    after_reboot,
                },
                Event::Stream { verdict, response },
            ) => {
                verdict.verify(intent, vm, challenge, "running")?;
                ensure!(
                    guest.manifest_sha256 == verdict.manifest_sha256
                        && guest.spki_sha256 == verdict.spki_sha256
                        && response.matches(&guest),
                    "Expected a complete synthetic stream from the provisioned guest"
                );
                Ok(if after_reboot {
                    Self::RecoveredStream
                } else {
                    Self::Streaming { guest }
                })
            }
            (Self::Streaming { guest }, Event::RebootTimeout { vm_id }) if vm_id == vm => {
                Ok(Self::RebootUncertain { guest })
            }
            (Self::DeleteUncertain, Event::VmStatus(record)) if record.vm_id == vm => {
                confirms_region(
                    &intent.region,
                    record.placed_region.as_deref(),
                    record.region.as_deref(),
                )?;
                match record.status.as_str() {
                    "decommissioned" => Ok(Self::VmDecommissioned),
                    "running" | "stopping" | "decommissioning" => Ok(Self::DeleteUncertain),
                    _ => bail!("Unconfirmed VM status. Do not retry deletion"),
                }
            }
            (Self::VmDecommissioned, Event::Release(allocation)) => {
                allocation.check_region(&intent.region)?;
                Ok(if allocation.released(vm)? {
                    Self::Released
                } else {
                    Self::VmDecommissioned
                })
            }
            _ => bail!("Unexpected event, VM or status. Keep the current rehearsal checkpoint"),
        }
    }
}
