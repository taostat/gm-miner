//! Attested end-to-end encrypted transport to Chutes `-TEE` models.
//!
//! Admission verifies, per `(credential, chute)`, that each discovered
//! instance's ML-KEM key is bound into a genuine `UpToDate` TDX quote whose
//! measurements Chutes publishes, alongside NRAS-verified GPUs under the same
//! nonce. Requests are then encrypted end to end to that key, and responses
//! are released only after they authenticate under it.

pub mod admission;
pub mod client;
pub mod crypto;
pub mod error;
pub mod evidence;
pub mod forward;
pub mod references;
pub mod stream;

pub use admission::Admissions;
pub use client::LiveChutes;
pub use error::ChutesError;
pub use forward::ChutesVerifier;

/// Header carrying the upstream model id Envoy selected for this request.
pub const SELECTOR_HEADER: &str = "x-gm-upstream-model";
pub const CHAT_COMPLETIONS: &str = "/v1/chat/completions";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChutesTarget {
    pub model: &'static str,
    pub chute_id: &'static str,
}

/// Every Chutes `-TEE` model gm sources, with the chute Chutes serves it from
/// (`llm.chutes.ai/v1/models`). `--verify-once` re-checks the pairs.
pub const TARGETS: [ChutesTarget; 17] = [
    target("Qwen/Qwen3-32B-TEE", "ac059e33-eb27-541c-b9a9-24b214036475"),
    target(
        "google/gemma-4-31B-turbo-TEE",
        "42ee92ba-a537-5a73-8741-876067750db7",
    ),
    target(
        "zai-org/GLM-5.1-TEE",
        "b048fe26-0352-5c46-acf7-335e527e7f3d",
    ),
    target(
        "Qwen/Qwen3.6-27B-TEE",
        "7aa5e899-c0ba-5482-af48-d3f31d635c9f",
    ),
    target(
        "Qwen/Qwen3-235B-A22B-Thinking-2507-TEE",
        "21d129e5-8426-5c29-a6be-844e0f5f5e30",
    ),
    target(
        "unsloth/Mistral-Nemo-Instruct-2407-TEE",
        "7725a31d-28df-5bb7-9d29-c23b49df5472",
    ),
    target(
        "zai-org/GLM-5.2-TEE",
        "08901219-159f-55a7-87cf-9d0d02744668",
    ),
    target(
        "moonshotai/Kimi-K3-TEE",
        "0bb5d4c2-b5da-587d-b88e-62b4839028ec",
    ),
    target(
        "Nemotron-3-Nano-Omni-30B-TEE",
        "761ccdab-2e3d-5268-ab03-55f8ba94a80c",
    ),
    target(
        "Amazon-FMR/Ergo-TEE",
        "53acf3b1-e0a0-5a20-940e-a3972b14d68f",
    ),
    target(
        "deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE",
        "567d2b06-2bd7-5df8-9d45-a4164743116c",
    ),
    target(
        "Qwen/Qwen3.5-27B-TEE",
        "d24fc0ce-25e3-5377-8e8a-af99ee9bb70d",
    ),
    target(
        "google/gemma-4-26B-A4B-it-TEE",
        "b7b1b4f3-284f-52f6-99c1-65097fab1ad5",
    ),
    target(
        "dealignai/GLM-5.3-Flash-UNCENSORED-TEE",
        "c8fe05ec-7a34-571d-9808-4cd64fc8316e",
    ),
    target(
        "dealignai/DeepSeek-V4.1-Flash-1214-UNCENSORED-TEE",
        "21bde615-9ded-5c1b-8252-1c5eb5bb270a",
    ),
    target(
        "orcarouter/Qwen3.8-27B-Uncensored-TEE",
        "efb78c51-998a-5b4b-b9cc-2242b7ae87e9",
    ),
    target(
        "coder3101/gemma-4-31B-it-heretic-TEE",
        "9643396e-db40-50b0-96ae-af7c26469fa2",
    ),
];

const fn target(model: &'static str, chute_id: &'static str) -> ChutesTarget {
    ChutesTarget { model, chute_id }
}

#[must_use]
pub fn target_for_model(model: &str) -> Option<ChutesTarget> {
    TARGETS.iter().copied().find(|target| target.model == model)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_target_is_a_distinct_tee_model_on_a_distinct_chute() {
        let mut models = TARGETS.map(|target| target.model).to_vec();
        let mut chutes = TARGETS.map(|target| target.chute_id).to_vec();
        models.sort_unstable();
        models.dedup();
        chutes.sort_unstable();
        chutes.dedup();
        assert_eq!(models.len(), TARGETS.len());
        assert_eq!(chutes.len(), TARGETS.len());
        assert!(TARGETS.iter().all(|target| target.model.ends_with("-TEE")));
    }

    #[test]
    fn selectors_off_the_list_have_no_target() {
        assert!(target_for_model("zai-org/GLM-5.2").is_none());
        assert!(target_for_model("zai-org/glm-5.2-tee").is_none());
        assert_eq!(
            target_for_model("zai-org/GLM-5.2-TEE").map(|target| target.chute_id),
            Some("08901219-159f-55a7-87cf-9d0d02744668")
        );
    }
}
