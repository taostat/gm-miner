# Miner model sourcing matrix

Use this table to answer one question: **I want to provide a model — where can
I source it from?**

Snapshot date: **2026-11-04**. This is a miner setup matrix, not a buyer product
catalog. It distinguishes transport capability from registry admission:

* A direct/API-key source is declarable when the registry publishes the route
  and the worker passes its normal capability checks.
* Direct Anthropic/OpenAI supply additionally requires verified key slots enforced
  inside the miner runtime.
* Azure OpenAI chat completions and Microsoft Foundry Messages forward request
  bodies unchanged through Envoy. Cloud registration, recovery and declaration
  require registry capability `upstream-model-echo`; `gmcli deploy` also checks
  the approved image for `upstream-model-hop`. Declarations leave per-worker
  eligibility to the registry. Azure Responses is unqualified because its echo
  is the deployment name. Bedrock Mantle accepts models listed in the fixed
  network-selected registry binding snapshot in `us-east-1`; it requires the
  `bedrock-mantle-model-bindings-v1` approved image feature and the selected
  binding's row revision. The measured adapter validates the raw provider
  response identity, then canonicalizes the response model before content release.
  Unadmitted models remain unavailable. A known model id or successful
  HTTP probe is not sufficient.

The adapter keeps its 20 MiB body limit and requires a strict duplicate-key-free
top-level JSON object, a valid bound `model`, and boolean `stream` when present.
It rewrites only `model` and leaves every other body field and content block to
Bedrock's validation. It checks the gateway execution policy, binding revision,
JSON content type, and Anthropic version. It forwards one optional
`anthropic-beta` value unchanged when it is a visible-ASCII comma-separated
HTTP-token list of at most 1024 bytes. Malformed, repeated, or overlong values
receive the standard 400 Header reject. The adapter has no beta-name allowlist;
Bedrock decides which beta values a model supports. Other buyer headers are
ignored and never forwarded. The upstream request uses the worker's configured
Bedrock credential.

Unknown response fields, content blocks, deltas, and SSE event types pass through.
The adapter still validates the raw model identity before releasing content and
enforces SSE framing, size bounds, and message start/termination ordering. Unknown
events before `message_start` are buffered until identity is verified; malformed
frames and known events in the wrong order are rejected immediately.

The gateway protocol, image feature, and binding revisions are unchanged. Gateways
that send the required execution policy and binding revision can use the updated
miner; gateways that omit either header still receive a 400. Older miners retain
their request restrictions, so newly accepted body fields and beta headers can
still receive 400s during a mixed-image rollout.

After a successful refresh, Bedrock bindings are fetched again in 60 seconds. A
last-known-good snapshot remains valid for 15 minutes after its successful
fetch. Failed refreshes retry with jittered exponential backoff but do not extend
the snapshot's validity. The 15-second fetch timeout and maximum retry delay fit
within the 60-second cadence. A missing snapshot, absent model, or newer requested
row revision requests a shared refresh. Requests join an in-flight fetch and
re-check once after it finishes, bounded by its 15-second timeout. During the
three-second post-success gap, a request waits out the remaining gap, then joins
the shared fetch at the gap's end; its total wait is bounded by the gap remainder
plus the fetch timeout. During failure backoff, requests immediately re-check
the current snapshot and return the existing reject if it still does not match.
Lower revisions receive an immediate 409 without a fetch, even after snapshot
expiry.
The adapter rechecks the current binding after reading the request body and
immediately before dispatch.
Requests already dispatched finish against the binding captured for that request;
a later mapping change does not replay or retarget them.

Name each Azure OpenAI or Foundry deployment **exactly the canonical gm model id**.
The image enumerates the bound account's deployments through ARM. Each deployment
named X in that adapter's catalog must serve model X with format `OpenAI` (Azure
OpenAI) or `Anthropic` (Foundry), using exact ASCII comparison. A mismatch blocks
boot or takes the worker offline on the 60-second deployment poll. Non-catalog
names are ignored by this binding check; absent deployments are the registry's
per-offer probe and gateway's concern. The gateway's per-response echo check and
registry contract remain unchanged.

`gmcli doctor` lists ARM name, format, model and version, flags every catalog-named
violation and sends one 1-token probe per honestly named catalog deployment,
printing the echoed `model` against its name. Offers use canonical `provider/model`.

See [Foundry setup](foundry-setup.md) for deployment creation prerequisites,
the creation API version, and the replacement procedure. The verifier reads
deployment identities; it does not create or replace deployments.

The backticked `provider/model` is the pair to pass to
`gmcli declare-product` for a direct route. See
[sourcing.md](sourcing.md) for complete commands and route selection rules. Run
`gmcli sources` against your chosen network before deploying: it is the live
authority for which explicit routes that registry has published.

Sources marked **disabled in catalog** have miner transport support, but their
routes are disabled in the curated catalog. They are listed for completeness;
their presence here does not establish registry admission.

| Model you want to provide | Sources and admission status |
|---|---|
| `claude-fable-5` | Anthropic API: `anthropic/claude-fable-5` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-fable-5-1` | Anthropic API: `anthropic/claude-fable-5-1` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-haiku-4-5` | Anthropic API: `anthropic/claude-haiku-4-5` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-haiku-5-5` | Anthropic API: `anthropic/claude-haiku-5-5` (`--anthropic`) |
| `claude-opus-4-7` | Anthropic API: `anthropic/claude-opus-4-7` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-opus-4-8` | Anthropic API: `anthropic/claude-opus-4-8` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-opus-5` | Anthropic API: `anthropic/claude-opus-5` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-opus-5-5` | Anthropic API: `anthropic/claude-opus-5-5` (`--anthropic`) |
| `claude-sonnet-4-6` | Anthropic API: `anthropic/claude-sonnet-4-6` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-sonnet-5` | Anthropic API: `anthropic/claude-sonnet-5` (`--anthropic`); Microsoft Foundry: ARM-verified transport |
| `claude-sonnet-5-5` | Anthropic API: `anthropic/claude-sonnet-5-5` (`--anthropic`) |
| `DeepSeek V4 Flash 0731` | Engy: `engy/deepseek-v4-flash-0731` (`--engy`); DeepInfra: `deepinfra/deepseek-ai/DeepSeek-V4-Flash-0731` (`--deepinfra`) |
| `DeepSeek V4.1 Flash` | DeepInfra: `deepinfra/deepseek-ai/DeepSeek-V4.1-Flash` (`--deepinfra`); Engy: `engy/deepseek-v4.1-flash` (`--engy`); KubeTEE (TEE sibling): `kubetee/deepseek/deepseek-v4.1-flash` (`--kubetee`) |
| `DeepSeek V4.1 Flash TEE` | KubeTEE: `kubetee/deepseek/deepseek-v4.1-flash` (`--kubetee`) |
| `DeepSeek V4.1 Flash 1017` | KubeTEE (TEE sibling): `kubetee/deepseek/deepseek-v4.1-flash-1017` (`--kubetee`) |
| `DeepSeek V4.1 Flash 1017 TEE` | KubeTEE: `kubetee/deepseek/deepseek-v4.1-flash-1017` (`--kubetee`) |
| `DeepSeek V4.1 Flash 1214 TEE` | Chutes: `chutes/deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE` (`--chutes`) |
| `Ergo 1.0` | Engy: `engy/ergo-1.0` (`--engy`) |
| `Ergo 1.0 TEE` | Chutes: `chutes/Amazon-FMR/Ergo-TEE` (`--chutes`) |
| `FLUX.2 klein 4B` | DeepInfra: `deepinfra/black-forest-labs/FLUX-2-klein-4b` (`--deepinfra`); NEAR confidential inference (**disabled in catalog**): `near/black-forest-labs/FLUX.2-klein-4B` (`--near`); KubeTEE (**disabled in catalog**): `kubetee/black-forest-labs/flux.2-klein-4b` (`--kubetee`) |
| `Gemini 3.1 Flash Image` | Google native `generateContent`: `gemini/gemini-3.1-flash-image` (`--google`) |
| `Gemini 3.1 Flash Lite` | Google: `gemini/gemini-3.1-flash-lite` (`--google`) |
| `Gemini 3.1 Flash Lite Image` | Google native `generateContent`: `gemini/gemini-3.1-flash-lite-image` (`--google`) |
| `Gemini 3.1 Pro Preview` | Google: `gemini/gemini-3.1-pro-preview` (`--google`) |
| `Gemini 3.5 Flash Lite` | Google: `gemini/gemini-3.5-flash-lite` (`--google`) |
| `Gemini 3.6 Flash` | Google: `gemini/gemini-3.6-flash` (`--google`) |
| `Gemini 3.8 Flash` | Google: `gemini/gemini-3.8-flash` (`--google`) |
| `Gemini 4 Carbon` | Google: `gemini/gemini-4-carbon` (`--google`) |
| `Gemma 4 26B A4B TEE` | Chutes: `chutes/google/gemma-4-26B-A4B-it-TEE` (`--chutes`) |
| `Gemma 4 31B Turbo TEE` | Chutes: `chutes/google/gemma-4-31B-turbo-TEE` (`--chutes`) |
| `GLM-5.1 TEE` | Chutes: `chutes/zai-org/GLM-5.1-TEE` (`--chutes`) |
| `GLM-5.2` | Z.ai API: `zai/glm-5.2` (`--zai`); DeepInfra: `deepinfra/zai-org/GLM-5.2` (`--deepinfra`); Engy: `engy/glm-5.2` (`--engy`); Moonmath ZRO: `moonmath/glm-5.2` (`--moonmath`); Chutes (TEE sibling): `chutes/zai-org/GLM-5.2-TEE` (`--chutes`); KubeTEE (TEE sibling): `kubetee/z-ai/glm-5.2` (`--kubetee`) |
| `GLM-5.2 TEE` | Chutes: `chutes/zai-org/GLM-5.2-TEE` (`--chutes`); KubeTEE: `kubetee/z-ai/glm-5.2` (`--kubetee`) |
| `GLM-5.3` | Z.ai API: `zai/glm-5.3` (`--zai`); Engy: `engy/glm-5.3` (`--engy`); DeepInfra: `deepinfra/zai-org/GLM-5.3` (`--deepinfra`); KubeTEE (TEE sibling): `kubetee/z-ai/glm-5.3` (`--kubetee`) |
| `GLM-5.3 TEE` | KubeTEE: `kubetee/z-ai/glm-5.3` (`--kubetee`) |
| `GLM-5.3-Flash` | Z.ai API: `zai/glm-5.3-flash` (`--zai`); Engy: `engy/glm-5.3-flash` (`--engy`); DeepInfra: `deepinfra/zai-org/GLM-5.3-Flash` (`--deepinfra`); KubeTEE (TEE sibling): `kubetee/z-ai/glm-5.3-flash` (`--kubetee`) |
| `GLM-5.3-Flash TEE` | KubeTEE: `kubetee/z-ai/glm-5.3-flash` (`--kubetee`); NEAR confidential inference: `near/z-ai/glm-5.3-flash` (`--near`) |
| `GPT-5.4` | OpenAI API: `openai/gpt-5.4` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.4 mini` | OpenAI API: `openai/gpt-5.4-mini` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.4 nano` | OpenAI API: `openai/gpt-5.4-nano` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.5` | OpenAI API: `openai/gpt-5.5` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.5 Pro` | OpenAI API: `openai/gpt-5.5-pro` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.6 Luna` | OpenAI API: `openai/gpt-5.6-luna` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.6 Sol` | OpenAI API: `openai/gpt-5.6-sol` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-5.6 Terra` | OpenAI API: `openai/gpt-5.6-terra` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-6 Astra` | OpenAI API: `openai/gpt-6-astra` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-6 Luna` | OpenAI API: `openai/gpt-6-luna` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-6 Sol` | OpenAI API: `openai/gpt-6-sol` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-6.1 Sol` | OpenAI API: `openai/gpt-6.1-sol` (`--openai`); Azure OpenAI: ARM-verified transport |
| `GPT-6.1 Terra` | OpenAI API: `openai/gpt-6.1-terra` (`--openai`); Azure OpenAI: ARM-verified transport |
| `gpt-oss-20b` | DeepInfra: `deepinfra/openai/gpt-oss-20b` (`--deepinfra`); chat completions only |
| `Kimi K3` | Moonshot API: `moonshot/kimi-k3` (`--moonshot`); DeepInfra: `deepinfra/moonshotai/Kimi-K3` (`--deepinfra`); Engy: `engy/kimi-k3` (`--engy`); Moonmath ZRO: `moonmath/kimi-k3` (`--moonmath`); Chutes (TEE sibling): `chutes/moonshotai/Kimi-K3-TEE` (`--chutes`); KubeTEE (TEE sibling): `kubetee/moonshotai/kimi-k3` (`--kubetee`) |
| `Kimi K3 TEE` | Chutes: `chutes/moonshotai/Kimi-K3-TEE` (`--chutes`); KubeTEE: `kubetee/moonshotai/kimi-k3` (`--kubetee`) |
| `Kimi K3.1 Pro` | Moonshot API: `moonshot/kimi-k3.1-pro` (`--moonshot`); Engy: `engy/kimi-k3.1-pro` (`--engy`); KubeTEE (TEE sibling): `kubetee/moonshotai/kimi-k3.1-pro` (`--kubetee`) |
| `Kimi K3.1 Pro TEE` | KubeTEE: `kubetee/moonshotai/kimi-k3.1-pro` (`--kubetee`) |
| `MiMo V2.6 Pro Ultraspeed` | KubeTEE (TEE sibling): `kubetee/xiaomi/mimo-v2.6-pro` (`--kubetee`) |
| `MiMo V2.6 Pro Ultraspeed TEE` | KubeTEE: `kubetee/xiaomi/mimo-v2.6-pro` (`--kubetee`) |
| `MiniMax H3` | Engy: `engy/MiniMax-H3` (`--engy`, native async video API) |
| `Mistral Nemo Instruct 2407 TEE` | Chutes: `chutes/unsloth/Mistral-Nemo-Instruct-2407-TEE` (`--chutes`) |
| `Nano Banana 2.1` | Google native `generateContent`: `gemini/gemini-nano-banana-2.1` (`--google`) |
| `Nano Banana 3` | Google native `generateContent`: `gemini/gemini-nano-banana-3` (`--google`) |
| `Nano Banana Pro` | Google native `generateContent`: `gemini/gemini-3-pro-image` (`--google`) |
| `Nemotron 3 Nano Omni 30B TEE` | Chutes: `chutes/Nemotron-3-Nano-Omni-30B-TEE` (`--chutes`) |
| `o3` | OpenAI API: `openai/o3` (`--openai`); Azure OpenAI: ARM-verified transport |
| `o4-mini` | OpenAI API: `openai/o4-mini` (`--openai`); Azure OpenAI: ARM-verified transport |
| `Qwen3 235B A22B Thinking 2507 TEE` | Chutes: `chutes/Qwen/Qwen3-235B-A22B-Thinking-2507-TEE` (`--chutes`) |
| `Qwen3 32B TEE` | Chutes: `chutes/Qwen/Qwen3-32B-TEE` (`--chutes`) |
| `Qwen3.5 27B TEE` | Chutes: `chutes/Qwen/Qwen3.5-27B-TEE` (`--chutes`) |
| `Qwen3.6 27B TEE` | Chutes: `chutes/Qwen/Qwen3.6-27B-TEE` (`--chutes`) |
| `Qwen3.6 35B A3B` | Engy: `engy/qwen3.6-35b-a3b` (`--engy`); DeepInfra: `deepinfra/Qwen/Qwen3.6-35B-A3B` (`--deepinfra`) |
| `Qwen3.8 27B` | Engy: `engy/qwen3.8-27b` (`--engy`); DeepInfra: `deepinfra/Qwen/Qwen3.8-27B` (`--deepinfra`) |
| `Seedream 5.5` | DeepInfra (**disabled in catalog**): `deepinfra/ByteDance/Seedream-5.5` (`--deepinfra`) |
| `Veo 3.1 Fast` | DeepInfra (**disabled in catalog**): `deepinfra/google/veo-3.1-fast` (`--deepinfra`) |
| `Wan 2.6 T2V` | DeepInfra (**disabled in catalog**): `deepinfra/Wan-AI/Wan2.6-T2V` (`--deepinfra`) |

Routes marked `TEE sibling` are shared through the catalog's explicit link from a TEE buyer product to its ordinary sibling.

The buyer APIs for `FLUX.2 klein 4B` and `Seedream 5.5` use the OpenAI images
shape, `POST /v1/images/generations` with `response_format: "b64_json"`.
DeepInfra serves FLUX through native
`POST /v1/inference/black-forest-labs/FLUX-2-klein-4b` after gateway adaptation.
That native route requires an approved image carrying `deepinfra-native-images`;
the miner forwards that native request unchanged without retries. The Seedream
route starts disabled pending verification of output dimensions and seed handling.
Once enabled, it requires an approved image with `deepinfra-openai-images`.
The miner rewrites the image POST to `/v1/openai/images/generations` and sends
it once. Check `gmcli sources` for route availability.

Gemini image-generation SKUs use the native
`POST /v1beta/models/{model}:generateContent` request shape. Envoy forwards
that path and body unchanged to Google's Gemini API; there is no Interactions
route in the MVP. Routine capability/health probes stay text-only and must not
request image output, so a probe does not create a paid image.

These definitions, publication, discovery, and declaration are supported on
both networks. Pass `--network` explicitly when changing an image offer so the
intended registry is unambiguous.

`gmcli check-streaming` prints each worker's status and image, last successful
attestation, any attestation error, recovery details and unverified key slots.
For every offered product it prints whether that worker serves it and whether
it is eligible, with ineligibility reasons and hints beneath. It also prints
the gateway traffic measurements recorded for each worker by provider/model:
TTFT, TPS, success percentage and requests. It sends no requests to workers.
