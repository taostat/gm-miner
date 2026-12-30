# Sourcing routes: the upstreams that can serve a buyer product

A **buyer product** is what a buyer asks for — `zai/glm-5.2`, `anthropic/claude-sonnet-4-6`.
A **route** is how your worker fulfils it: which host it calls, with which key.

One buyer product can have several routes, and none of them is the canonical one.
`zai/glm-5.2` is the open GLM weights; Z.ai runs an API for them, and so do
DeepInfra, Engy, Moonmath and NEAR. The product id names the model, not the
company you buy it from. Buyers see the product they asked for either way.

Routes differ on more than price — latency, availability, region, context window,
and data handling all vary between hosts serving identical weights. Price is
usually why you pick one, but it is not the only reason.

Run `gmcli sources` to see the routes available to you now, whether any of your
workers can serve them, and the exact command to declare each. This document
explains the table and how to set each upstream up.

## The routes

| Buyer product | Route | Upstream host | Key flag |
|---|---|---|---|
| `nvidia/nemotron-3-nano-omni-30b-tee` | `chutes/Nemotron-3-Nano-Omni-30B-TEE` | retired by Chutes (2026-10-28) | `--chutes` |
| `qwen/qwen3-235b-a22b-thinking-2507-tee` | `chutes/Qwen/Qwen3-235B-A22B-Thinking-2507-TEE` | retired by Chutes (2026-10-28) | `--chutes` |
| `qwen/qwen3-32b-tee` | `chutes/Qwen/Qwen3-32B-TEE` | retired by Chutes (2026-10-28) | `--chutes` |
| `qwen/qwen3.5-397b-a17b-tee` | `chutes/Qwen/Qwen3.5-397B-A17B-TEE` | retired by Chutes (2026-12-15) | `--chutes` |
| `qwen/qwen3.5-27b-tee` | `chutes/Qwen/Qwen3.5-27B-TEE` | `llm.chutes.ai` | `--chutes` |
| `qwen/qwen3.6-27b-tee` | `chutes/Qwen/Qwen3.6-27B-TEE` | `llm.chutes.ai` | `--chutes` |
| `qwen/qwen3.8-27b-uncensored-tee` | `chutes/orcarouter/Qwen3.8-27B-Uncensored-TEE` | `llm.chutes.ai` | `--chutes` |
| `deepseek/deepseek-v3.2-tee` | `chutes/deepseek-ai/DeepSeek-V3.2-TEE` | retired by Chutes (2026-12-15) | `--chutes` |
| `deepseek/deepseek-v4-flash-0731-tee` | `chutes/deepseek-ai/DeepSeek-V4-Flash-0731-TEE` | retired by Chutes (2026-12-15) | `--chutes` |
| `deepseek/deepseek-v4.1-flash-1214-tee` | `chutes/deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE` | `llm.chutes.ai` | `--chutes` |
| `deepseek/deepseek-v4.1-flash-1214-uncensored-tee` | `chutes/dealignai/DeepSeek-V4.1-Flash-1214-UNCENSORED-TEE` | `llm.chutes.ai` | `--chutes` |
| `google/gemma-4-26b-a4b-it-tee` | `chutes/google/gemma-4-26B-A4B-it-TEE` | `llm.chutes.ai` | `--chutes` |
| `google/gemma-4-31b-heretic-tee` | `chutes/coder3101/gemma-4-31B-it-heretic-TEE` | `llm.chutes.ai` | `--chutes` |
| `google/gemma-4-31b-turbo-tee` | `chutes/google/gemma-4-31B-turbo-TEE` | `llm.chutes.ai` | `--chutes` |
| `moonshot/kimi-k2.6-tee` | `chutes/moonshotai/Kimi-K2.6-TEE` | retired by Chutes (2026-12-15) | `--chutes` |
| `moonshot/kimi-k3-tee` | `chutes/moonshotai/Kimi-K3-TEE` | `llm.chutes.ai` | `--chutes` |
| `amazon/ergo-1.0-tee` | `chutes/Amazon-FMR/Ergo-TEE` | `llm.chutes.ai` | `--chutes` |
| `mistral/mistral-nemo-instruct-2407-tee` | `chutes/unsloth/Mistral-Nemo-Instruct-2407-TEE` | retired by Chutes (2026-10-28) | `--chutes` |
| `zai/glm-5.1-tee` | `chutes/zai-org/GLM-5.1-TEE` | `llm.chutes.ai` | `--chutes` |
| `zai/glm-5.2-tee` | `chutes/zai-org/GLM-5.2-TEE` | `llm.chutes.ai` | `--chutes` |
| `zai/glm-5.3-flash-uncensored-tee` | `chutes/dealignai/GLM-5.3-Flash-UNCENSORED-TEE` | `llm.chutes.ai` | `--chutes` |
| `zai/glm-5.2` | `deepinfra/zai-org/GLM-5.2` | `api.deepinfra.com` | `--deepinfra` |
| `zai/glm-5.3` | `deepinfra/zai-org/GLM-5.3` | `api.deepinfra.com` | `--deepinfra` |
| `zai/glm-5.3-flash` | `deepinfra/zai-org/GLM-5.3-Flash` | `api.deepinfra.com` | `--deepinfra` |
| `zai/glm-5.4` | `deepinfra/zai-org/GLM-5.4` | `api.deepinfra.com` | `--deepinfra` |
| `moonshot/kimi-k3` | `deepinfra/moonshotai/Kimi-K3` | `api.deepinfra.com` | `--deepinfra` |
| `deepseek/deepseek-v4-flash-0731` | `deepinfra/deepseek-ai/DeepSeek-V4-Flash-0731` | `api.deepinfra.com` | `--deepinfra` |
| `deepseek/deepseek-v4.1-flash` | `deepinfra/deepseek-ai/DeepSeek-V4.1-Flash` | `api.deepinfra.com` | `--deepinfra` |
| `deepseek/deepseek-v4.1-flash-1017` | `deepinfra/deepseek-ai/DeepSeek-V4.1-Flash-1017` | `api.deepinfra.com` | `--deepinfra` |
| `qwen/qwen3.6-35b-a3b` | `deepinfra/Qwen/Qwen3.6-35B-A3B` | `api.deepinfra.com` | `--deepinfra` |
| `qwen/qwen3.8-27b` | `deepinfra/Qwen/Qwen3.8-27B` | `api.deepinfra.com` | `--deepinfra` |
| `openai/gpt-oss-20b` | `deepinfra/openai/gpt-oss-20b` | `api.deepinfra.com` | `--deepinfra` |
| `google/veo-3.1-fast` | `deepinfra/google/veo-3.1-fast` | `api.deepinfra.com` | `--deepinfra` |
| `wan-ai/wan-2.6-t2v` | `deepinfra/Wan-AI/Wan2.6-T2V` | `api.deepinfra.com` | `--deepinfra` |
| `zai/glm-5.2` | `engy/glm-5.2` | `api.engy.ai` | `--engy` |
| `deepseek/deepseek-v4-flash-0731` | `engy/deepseek-v4-flash-0731` | `api.engy.ai` | `--engy` |
| `deepseek/deepseek-v4.1-flash` | `engy/deepseek-v4.1-flash` | `api.engy.ai` | `--engy` |
| `deepseek/deepseek-v4.1-flash-1017` | `engy/deepseek-v4.1-flash-1017` | `api.engy.ai` | `--engy` |
| `deepseek/deepseek-v4.1-flash-1214` | `engy/deepseek-v4.1-flash-1214` | `api.engy.ai` | `--engy` |
| `qwen/qwen3.6-35b-a3b` | `engy/qwen3.6-35b-a3b` | `api.engy.ai` | `--engy` |
| `qwen/qwen3.8-27b` | `engy/qwen3.8-27b` | `api.engy.ai` | `--engy` |
| `ornith/ornith-1.5-397b` | `engy/ornith-1.5-397b` | retired by Engy | `--engy` |
| `zai/glm-5.3` | `engy/glm-5.3` | `api.engy.ai` | `--engy` |
| `zai/glm-5.3-flash` | `engy/glm-5.3-flash` | `api.engy.ai` | `--engy` |
| `zai/glm-5.4` | `engy/glm-5.4` | `api.engy.ai` | `--engy` |
| `zai/glm-5.2-tee` | `kubetee/z-ai/glm-5.2` | retired by KubeTEE | `--kubetee` |
| `zai/glm-5.3-flash-tee` | `kubetee/z-ai/glm-5.3-flash-tee` | retired by KubeTEE (2026-12-11) | `--kubetee` |
| `zai/glm-5.3-flash-tee` | `kubetee/z-ai/glm-5.3-flash` | retired by KubeTEE | `--kubetee` |
| `zai/glm-5.3-tee` | `kubetee/z-ai/glm-5.3-tee` | retired by KubeTEE (2026-12-11) | `--kubetee` |
| `zai/glm-5.3-tee` | `kubetee/z-ai/glm-5.3` | retired by KubeTEE | `--kubetee` |
| `minimax/h3` | `kubetee/minimaxai/minimax-h3-tee` | `llm.kubetee.ai` (`/v1/videos`) | `--kubetee` |
| `minimax/h3` | `engy/MiniMax-H3` | `api.engy.ai` (`/v2/video_generation`) | `--engy` |
| `qwen/qwen3.8-flash-next` | `kubetee/qwen/qwen3.8-flash-next` | retired by KubeTEE | `--kubetee` |
| `deepseek/deepseek-v4-flash-0731` | `kubetee/deepseek/deepseek-v4-flash-0731` | retired by KubeTEE (2026-09-24) | `--kubetee` |
| `deepseek/deepseek-v4.1-flash-tee` | `kubetee/deepseek/deepseek-v4.1-flash` | retired by KubeTEE | `--kubetee` |
| `deepseek/deepseek-v4.1-flash-1017-tee` | `kubetee/deepseek/deepseek-v4.1-flash-1017-tee` | retired by KubeTEE (2026-12-11) | `--kubetee` |
| `deepseek/deepseek-v4.1-flash-1017-tee` | `kubetee/deepseek/deepseek-v4.1-flash-1017` | retired by KubeTEE | `--kubetee` |
| `moonshot/kimi-k3-tee` | `kubetee/moonshotai/kimi-k3-tee` | retired by KubeTEE (2026-12-11) | `--kubetee` |
| `moonshot/kimi-k3-tee` | `kubetee/moonshotai/kimi-k3` | retired by KubeTEE | `--kubetee` |
| `moonshot/kimi-k3.1-pro-tee` | `kubetee/moonshotai/kimi-k3.1-pro-tee` | `llm.kubetee.ai` | `--kubetee` |
| `moonshot/kimi-k3.1-pro-tee` | `kubetee/moonshotai/kimi-k3.1-pro` | renamed `kubetee/moonshotai/kimi-k3.1-pro-tee` (2026-12-09) | `--kubetee` |
| `bfl/flux.2-klein-4b` | `kubetee/black-forest-labs/flux.2-klein-4b` | retired by KubeTEE | `--kubetee` |
| `mistral/mistral-large-4-tee` | `kubetee/mistralai/mistral-large-4` | retired by KubeTEE (2026-11-03) | `--kubetee` |
| `ornith/ornith-1.5-397b-tee` | `kubetee/ornith/ornith-1.5-397b` | retired by KubeTEE (2026-11-03) | `--kubetee` |
| `xiaomi/mimo-v2.6-pro-ultraspeed-tee` | `kubetee/xiaomi/mimo-v2.6-pro-tee` | retired by KubeTEE (2026-12-10) | `--kubetee` |
| `xiaomi/mimo-v2.6-pro-ultraspeed-tee` | `kubetee/xiaomi/mimo-v2.6-pro` | retired by KubeTEE (2026-12-10) | `--kubetee` |
| `moonshot/kimi-k3` | `engy/kimi-k3` | `api.engy.ai` | `--engy` |
| `moonshot/kimi-k3.1-pro` | `engy/kimi-k3.1-pro` | `api.engy.ai` | `--engy` |
| `amazon/ergo-1.0` | `engy/ergo-1.0` | `api.engy.ai` | `--engy` |
| `zai/glm-5.2` | `moonmath/glm-5.2` | `zro.moonmath.ai` | `--moonmath` |
| `moonshot/kimi-k3` | `moonmath/kimi-k3` | `zro.moonmath.ai` | `--moonmath` |
| `zai/glm-5.1-tee` | `near/zai-org/GLM-5.1-FP8` | retired by NEAR (2026-09-24) | `--near` |
| `zai/glm-5.2-tee` | `near/z-ai/glm-5.2` | retired by NEAR (2026-09-24) | `--near` |
| `deepseek/deepseek-v4-flash-0731-tee` | `near/deepseek-ai/DeepSeek-V4-Flash` | retired by NEAR (2026-09-24) | `--near` |
| `qwen/qwen3.6-27b-tee` | `near/Qwen/Qwen3.6-27B-FP8` | retired by NEAR (2026-09-24) | `--near` |
| `google/gemma-4-31b-turbo-tee` | `near/google/gemma-4-31B-it` | retired by NEAR (2026-09-24) | `--near` |
| `qwen/qwen3.8-27b-tee` | `near/Qwen/Qwen3.8-27B` | `cloud-api.near.ai` (E2EE v4) | `--near` |
| `zai/glm-5.3-flash-tee` | `near/z-ai/glm-5.3-flash` | `cloud-api.near.ai` (E2EE v4) | `--near` |
| `bfl/flux.2-klein-4b` | `near/black-forest-labs/FLUX.2-klein-4B` | `cloud-api.near.ai` (E2EE v4) | `--near` |
| `bfl/flux.2-klein-4b` | `deepinfra/black-forest-labs/FLUX-2-klein-4b` | `api.deepinfra.com` | `--deepinfra` |

Source pairs that differ from their buyer are absent from the public catalog:
they are dispatch targets, not products a buyer can request by name. The
`gmcli sources` uses `GET /miners/products/routes` and lists every explicit
route, including self routes. It falls back to the older cross-product-only
endpoint while reporting a registry that predates the complete route catalog.

Video routes serve ordinary supply and require a worker image with `video-jobs-v1`.
Wan 2.6 serves 1920x1080 video; Veo 3.1-fast serves eight-second 1280x720 video.
Video suppliers may charge the miner when a job is accepted. If an accepted
job later fails, the buyer is not charged and the miner carries any upstream job cost.
Engy's `MiniMax-H3` route additionally requires the approved image feature
`engy-video-v2`, which proves its native create path disables retries. Older
`video-jobs-v1` images cannot serve it. The route uses the native asynchronous V2 task API and the existing
`--engy` key. Engy keeps video prompts and finished clips until the task is deleted, even
when account-level zero data retention is enabled; the gateway deletes the task after the
buyer's one-hour artifact window.

### KubeTEE media

The `--kubetee` key configures the [local verifier](#kubetee-attestation-verification)
for H3 video jobs and H3 image generation. The miner advertises `video-jobs-v1`
and `kubetee-no-retry-images`. Use `gmcli sources` to check which routes the
registry publishes and which workers can serve them. The verifier's model
list describes the models supported by the miner and upstream.

### Gemini image products

`gemini/gemini-3.1-flash-lite-image` and
`gemini/gemini-3.1-flash-image` are buyer products served through Google's
native `generateContent` API. Set the Google provider key with
`gmcli set-api-keys --google ...`, deploy, and use an explicit `--network`
when declaring either product. Their definitions are available on both
networks so pricing, status, and catalog payloads can decode their image input
and output dimensions.

### Cloud transport variants and admission

The image retains three cloud transports. Azure OpenAI chat completions and
Foundry Messages forward request bodies unchanged through Envoy. Azure Responses is
explicitly rejected because its echo is the deployment name. Bedrock Mantle accepts models
from the fixed network-selected registry binding snapshot in `us-east-1` and requires the
`bedrock-mantle-model-bindings-v1` approved image feature plus the selected row revision.
The adapter validates the raw provider identity and canonicalizes the response model before
content release. It rewrites only the bound request model and forwards every other
body field for Bedrock to validate. Older images and unadmitted models remain
unavailable. Selecting one per worker does
**not** make every model on that provider a registry-admissible route, and a
successful upstream probe is not evidence of admission:

| Buyer product | Route | Selector |
|---|---|---|
| `anthropic/*` | AWS Bedrock Mantle | `--anthropic-upstream bedrock` — `us-east-1` only; requires a current fixed-registry model binding, the approved `bedrock-mantle-model-bindings-v1` image, and the binding's row revision on the exact Messages route |
| `anthropic/*` | Claude on Microsoft Foundry | `--anthropic-upstream foundry` (see [foundry-setup.md](foundry-setup.md)) — qualified measured transport |
| `openai/*` | Azure OpenAI chat completions | `--openai-upstream azure` — qualified measured transport; `/v1/responses` is rejected |

Name each Azure or Foundry deployment exactly the canonical gm model id. The
image verifies through ARM that a deployment named X in the adapter's catalog
serves model X, with exact ASCII names and format `OpenAI` for Azure OpenAI or
`Anthropic` for Foundry. A mismatch fails the boot gate and is definitive during
periodic verification. Non-catalog names are ignored
by this binding check; missing deployments are handled by registry per-offer probes
and the gateway. The gateway still checks each response's model echo.

[Foundry setup](foundry-setup.md) gives the deployment creation prerequisites,
creation API version, and replacement procedure. These operator actions are
separate from the verifier's ARM reads.

The CLI retains the `upstream-model-hop` image feature check and the
`upstream-model-echo` registry capability fence. Declare qualified cloud routes
with the same canonical `provider/model` as direct routes. `gmcli doctor` lists
ARM name, format, model and version, flags catalog-named violations, then sends
one 1-token request per honestly named catalog deployment and prints its model echo.
Direct Anthropic/OpenAI routes still require verified key slots enforced inside
the miner runtime.

## One lottery entry per worker

A worker may offer several routes into one buyer product. For each request, the
gateway first removes routes that cannot serve its capability envelope or fail
another admission gate, then keeps that worker's cheapest surviving route.
Source pair and route id only break equal-cost ties. The worker receives one
lottery entry regardless of how many routes it offers.

## How you are paid

Settlement is on the **buyer** product's retail, whichever route served it:

```
your rate per Mtok = buyer_retail[dimension] x (10000 - discount_bp) / 10000
```

The discount applies to every dimension the buyer product prices — input and
output always, plus prompt-cache, audio, image and long-context rates where the
model has them. So for `zai/glm-5.2` at a buyer retail of $1.40 in / $4.40 out,
declaring any of its routes at `--discount-pct 5` pays you:

```
in:  $1.40 x 9500 / 10000 = $1.330 per Mtok
out: $4.40 x 9500 / 10000 = $4.180 per Mtok
```

`gmcli declare-product` prints the resolved figure for every priced dimension
and asks you to confirm before it sends anything. What it sends is the
percentage; the registry resolves the figures against its own retail when it
records the offer.

Your spread is that figure minus whatever the upstream charges you for the same
tokens, and it is what differs between routes. `gmcli sources` shows the buyer
retail in the `BUYER RETAIL / MTOK` column so you can compute the left-hand
side; the right-hand side is between you and the upstream. A trailing `+N` in
that column counts the dimensions the buyer product prices beyond input and
output.

> **A route's own catalog price is not your cost.** The registry carries a price
> row for each route, but it mirrors the buyer product — it exists so the dispatch
> machinery has a well-formed row, not to describe what the upstream bills you.
> Get your real cost from the upstream's own pricing page. This is why the
> endpoint does not surface it and why `gmcli sources` does not show it.

If an upstream sells capacity by subscription or prepaid pack rather than purely
per token, your cost per token depends on how much of the allowance you use and
whether it expires. Work that out before you set a discount; gm cannot compute it
for you.

DeepInfra's cached-input price for DeepSeek V4 Flash 0731 was $0.016/Mtok on
2026-08-26, above the buyer product's $0.014/Mtok cache retail. Because one
discount applies to every dimension, that route cannot be profitable on cached
tokens in isolation. Price it only against a measured blended traffic mix with
enough margin for the mix and upstream price to move.

## Setting up a route

Three steps, in order.

**1. Set the upstream key.** Keys are baked into your TEE at deploy time and are
never seen by gm:

```sh
gmcli set-api-keys --deepinfra <key>
gmcli set-api-keys --engy <key>
gmcli set-api-keys --kubetee <key>
gmcli set-api-keys --moonmath <key>
gmcli set-api-keys --near <key>
```

Like the other upstream flags, each accepts up to 8 semicolon-separated keys and
the miner advertises opaque slot ids for them — see
[multi-key-slots.md](multi-key-slots.md).

**2. Deploy, so the key reaches a worker.**

Choose the registry-attested `tdx.small` (1 vCPU / 2 GiB) or `tdx.medium` (2 vCPU / 4 GiB,
the default) size for the worker.

```sh
gmcli deploy
```

**3. Declare the route.** Use the route's **source pair**, including when the
source pair happens to equal the buyer pair:

```sh
gmcli declare-product --provider engy --model glm-5.2 --discount-pct 5
gmcli declare-product --provider engy --model kimi-k3 --discount-pct 5
gmcli declare-product --provider engy --model kimi-k3.1-pro --discount-pct 5
gmcli declare-product --provider engy --model ergo-1.0 --discount-pct 5
gmcli declare-product --provider engy --model deepseek-v4-flash-0731 --discount-pct 5
gmcli declare-product --provider engy --model deepseek-v4.1-flash --discount-pct 5
gmcli declare-product --provider engy --model qwen3.6-35b-a3b --discount-pct 5
gmcli declare-product --provider engy --model qwen3.8-27b --discount-pct 5
gmcli declare-product --provider engy --model glm-5.3 --discount-pct 5
gmcli declare-product --provider engy --model glm-5.3-flash --discount-pct 5
gmcli declare-product --provider engy --model glm-5.4 --discount-pct 5
gmcli declare-product --provider engy --model ornith-1.5-397b --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.2 --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.3 --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.3-Flash --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.4 --discount-pct 5
gmcli declare-product --provider deepinfra --model moonshotai/Kimi-K3 --discount-pct 5
gmcli declare-product --provider deepinfra --model deepseek-ai/DeepSeek-V4-Flash-0731 --discount-pct 5
gmcli declare-product --provider deepinfra --model deepseek-ai/DeepSeek-V4.1-Flash --discount-pct 5
gmcli declare-product --provider deepinfra --model Qwen/Qwen3.6-35B-A3B --discount-pct 5
gmcli declare-product --provider deepinfra --model Qwen/Qwen3.8-27B --discount-pct 5
gmcli declare-product --provider deepinfra --model openai/gpt-oss-20b --discount-pct 5
gmcli declare-product --provider kubetee --model moonshotai/kimi-k3.1-pro-tee --discount-pct 5
gmcli declare-product --provider near --model z-ai/glm-5.3-flash --discount-pct 5
gmcli declare-product --provider moonmath --model glm-5.2 --discount-pct 5
gmcli declare-product --provider moonmath --model kimi-k3 --discount-pct 5
```

### NEAR attestation enforcement

With a NEAR key configured, the miner starts a local verifier for
`Qwen/Qwen3.8-27B` and `z-ai/glm-5.3-flash` on `POST /v1/chat/completions`
and `black-forest-labs/FLUX.2-klein-4B` on `POST /v1/images/generations`.
The local `GET /v1/models` lists those capabilities. A one-token balance
probe exercises the same encrypted path as a buyer request.

The verifier attests each TLS connection to `cloud-api.near.ai`. WebPKI
validates the gateway certificate. A fresh Intel TDX quote binds the live
TLS key, gateway signing key and nonce. The verifier replays the RTMR3
events, matches the gateway compose hash to the live quote, and checks
the gateway app ID and NEAR KMS root against the image pins. The reviewed
deployment allow-list covers the model's key-holding proxy.

For each model the verifier checks every reported replica presenting the
pinned key. Each must attest that model and key, the TLS fingerprint and
the fresh nonce. The verifier checks the launcher identity, compose and
OS measurements, verifies the same instance's quoted compose-manager log,
and requires signed NVIDIA NRAS verdicts for the reported GPUs. Verified
keys last up to ten minutes, bounded by the earliest expiry of the Intel
collateral, NVIDIA verdicts, deployment checkpoint and any registry lease.

#### Deployment checkpoints and rollout

The image includes a baseline generated by gm-provider-audit from reviewed
NEAR compose files. The registry publishes a GM-signed checkpoint for
each model at `GET /attestations/near/checkpoint?model=…` on the network
selected by `GM_NETWORK`. Each checkpoint carries the reviewed policy
and observations of the measured instances. The policy lists allowed
compose-manager image digests. Every manager start retained in a quoted
action log must name one, and its digest must remain listed until that start
action ages out. A newer signed policy can
add reviewed deployment versions and key holders for existing models. It
must keep the compiled model set and include every compiled key holder,
network and compose repository. Every version that serves a model through
an added holder must be in paths where reviewed versions serve that model
through exactly one compiled holder, and the same compiled holder must be
identified on every path. Multiple possible predecessors or different
predecessors across paths do not identify an exact rename and are rejected.

The verifier checks every file digest against the reviewed versions for its
path, including optional digests on stops and bookkeeping actions. A stop
must identify a reviewed path. Without a digest, any file or service names
must still match a reviewed path and services defined on that path.
Services named by a `compose_up` must be defined in its exact
reviewed version; a missing or empty service list selects every service in
that version. A `compose_stage` may also name services of other reviewed
versions of the same path. For each key holder, the latest touching `compose_up` or
`compose_down` decides its state. A reviewed up must serve the selected
model through that holder. A down is accepted only when the latest earlier
touching up in the same manager lifetime is also reviewed and serves the
model through that holder. A holder whose latest touching action is a down
does not count as deployed; at least one holder must have a valid up as its
latest touching action. A `docker_restart` does not change this decision.
Checkpoint pruning keeps both the down and its earlier up. For logs that
have rotated, a checkpoint can supply earlier actions for the same model,
instance, boot, key and manager lifetime. The verifier joins the ordered
observations to the current quoted log and evaluates the resulting history.
For the same instance, boot, model and key, a manager restart must extend
the log in order and preserve entries within the seven-day retention window.
The verifier checks rotated file actions from the previous checkpoint against
the current policy before pruning them, including across a restart. Only
deployments after the latest start count toward the new lifetime.
Equal entries for one model and instance merge only when key, boot, visible
indices and history match, and every gateway address must list the same
number of entries for each model and instance. A compose version absent from
the signed policy needs an eligible registry lease to be reviewed for a
report.

1. Bootstrap each model with a survey while the quoted logs show the
   proxy deployment. The survey requires matching deployments at every
   gateway address. Publish signed checkpoints before upgrading miners.
2. Renew each checkpoint within its 18-hour lifetime, carrying forward
   the previous signed observation. The miner requires a current checkpoint
   for each model it uses. It can keep using a current cached copy during
   a registry outage. A missing or expired checkpoint pauses that model
   until a request obtains a valid copy. At startup and expiry the first
   request checks immediately. Concurrent requests share that check.
   While a checkpoint is unavailable, the next request after five seconds
   retries for that model.
3. Run `gm-near-verify-proxy --verify-once --model M --connect-ip IP`
   for every model and gateway address on the target network before
   directing traffic to the new image. This checks evidence without an
   inference charge. Compare the verified and listed replica counts.
4. For NEAR service redeployments, publish the reviewed policy and fresh
   observations for the new deployment. A miner with a current checkpoint
   checks for updates during key verification, at most once per minute.
   Each new manager lifetime needs its own deployment record. Changes
   to compiled measurements or keys
   require review and approval of a new miner image. Model keys live in
   `TARGETS` in `attestd/src/near_verify/mod.rs`, and gateway and launcher
   measurements in `attestd/src/near_verify/evidence.rs`.

#### Registry leases

After authenticating a replica's log and reconciling its checkpoint
history, the verifier checks for staged or started compose versions
missing from the signed policy. It requests leases from
`GET /attestations/tee/lease` on the checkpoint's origin. Each lease
describes one compose version by path and SHA-256 digest, with its services
and serving chains. The verifier adds eligible versions to a private copy
of the signed policy for that report. Keys, measurements, model targets
and key holders stay unchanged. The signed compose-manager image pins and
all service, stop and key-holder checks continue to apply.

The seven-day window begins at the earliest quoted staging or start of
that path and digest across the report and the model's signed checkpoint,
including replicas no longer in the report. The verifier skips versions
whose window has yet to begin or has ended. It skips all lookups if the
report has more than 16 unknown staged or started versions. Otherwise it
queries eligible versions concurrently, retrying once on transport errors
or unexpected statuses. A refusal, failed or unreadable lookup, or
mismatched answer leaves the version unreviewed. A leased version cannot
extend the key beyond the earliest lease deadline or ten minutes from the
start of the lookup. The verifier requires wire version 1 and ignores
unknown fields.

#### Requests, responses and billing

The verifier seals the buyer's exact request bytes to the independently
attested model key using E2EE v4. The selector, inner model, outer model
and attested model agree. Every inference carries `X-Model-Pub-Key` and
`x-no-aliasing: true`. Only a request confirmed unsent can be retried,
once, with fresh sealing on a newly attested connection.

The verifier releases authenticated decrypted answers. It holds final
chat usage until the authenticated stream end confirms the event count.
A single choice can carry final usage on its finishing delta. Multiple
choices require aggregate usage. An abort ends the response and withholds
usage. The verifier relays a single valid NEAR `inference-id` UUID as
`request-id` for supplier billing correlation. Background receipt checks compare model-signed
hashes with the sealed exchange.

The verifier uses the shared pool limits of eight idle connections per
model, 90 seconds idle, ten minutes total and 100 requests per connection.
The attestation fetch allows 120 seconds and 16 MiB. The inference deadline
matches the 1,800-second Envoy route timeout. The sealed request limit is
25 MiB. A shared 512 MiB budget covers buffered requests, sealing and
complete responses.

### Chutes TEE verification

With a Chutes key set, the image runs a co-located Chutes verifier, and every
`chutes/...-TEE` request for a confidential product is served through it. Before the first request to a
chute, the verifier fetches Chutes' signed evidence for the instances Chutes
offers under a fresh nonce and admits an instance when:

- its Intel TDX quote verifies at `UpToDate` TCB with the debug bit clear;
- the quote's `report_data` binds that nonce to the instance's end-to-end
  encryption key, and binds the key of the certificate that signed the evidence;
- on VM release 1.6.0 and later, `report_data` also binds the container image
  digest, the chute, the instance's launch config and the exact GPU and NVSwitch
  evidence, and the chute and launch config are the ones requested and listed by
  Chutes for that instance;
- its MRTD and runtime RTMR0-3 match a VM release Chutes publishes, from the
  measurement list compiled into this image;
- NVIDIA's attestation service verifies its GPUs under the same nonce.

Each request is then encrypted end to end to an admitted instance's key and
sent through Chutes' encrypted invocation endpoint; the response is released
only after it authenticates under the per-request key. Admissions are reused
for up to 15 minutes, within the evidence's own validity. The verifier renews
admissions in the background for every configured route, regardless of recent
traffic, about five minutes before expiry, so requests keep being served from
the current admission while Chutes' shared evidence rate limit is reached.
Chutes routes whose model id does not end in `-TEE`, and `-TEE` requests the
gateway marks with `x-gm-ordinary: 1` because they serve a non-confidential
product, use the direct HTTPS path to `llm.chutes.ai`.

The verifier's chute list and measurement references are compiled into the
measured image, so a new Chutes model or VM release is admitted after a new
image build and the normal image-approval process.

### KubeTEE attestation verification

With a KubeTEE key set, the image runs a local verifier for chat, model
discovery, image generation, and video jobs. It opens TLS 1.3 connections to
`llm.kubetee.ai` with session resumption disabled. Each new connection gets a
full handshake and a fresh nonce. The verifier admits AMD SEV-SNP connections
whose signed evidence and release pair pass the configured admission checks.

For each connection the verifier checks the following.

- The response echoes the nonce and names a nonblank pod for logging.
  Both `spec_version` and `report_data_input` must name `kubetee.attestation.v2`.
  The keyset subject must be `kubetee.attestation.v2/llm.kubetee.ai`.
  The keyset names the serving key and expires no later than the TLS leaf.
  The leaf must be valid at appraisal time and carry the per-boot key in
  the binding statement.
- The signed report commits to the framed key, nonce and context, including
  the keyset digest. Its `report_data` equals the SHA-384 digest padded to
  64 bytes with zeroes. The per-boot key signs that value. The verifier
  requires the base64 copy in `evidence.quote_report_data` to match it.
- The VCEK chains to the AMD root for the processor generation and matches
  the chip and reported TCB. The AMD-SB-3059 floor applies to launch, current
  and reported SNP firmware levels. The intermediate
  must pass AMD's CRL check. Debugging and migration are disabled and VMPL is 0.
- The [signed release document](https://kubetee.ai/.well-known/tee-measurements.json)
  lists the chip as active and the exact `(measurement, host_data)` pair.
  The guest policy must match. Each component of the current and reported TCB
  must meet the corresponding signed minimum.
- The pair must also appear in `GM_APPROVED_RELEASES` in
  `attestd/src/kubetee_verify/reference.rs`. Updating this list requires
  GM review and a new image. The signed and compiled release lists must name
  the same pair for the connection to be admitted.

Attestation, release document, CRL and model discovery requests require
complete HTTP 200 responses for success. A `Content-Range` header disqualifies
even a 200 response. The verifier parses the response bytes directly, so
`Content-Encoding` must be absent or a single `identity` value.
The document client requires TLS 1.3 and follows no redirects. The CRL
client also allows TLS 1.2 for `kdsintf.amd.com`. It connects only to that
host, follows no redirects and uses no proxy. The verifier checks the CRL's
ARK signature, issuer, authority key ID and update window.

Up to four new connections can undergo appraisal at once. When all four
slots are busy, a request that needs a new connection receives 503 before
dispatch. Requests can still use available pooled connections. The verifier checks
the release document, keyset, AMD certificates and CRL at the final appraisal
time. A connection serves one request at a time and retires at the earliest of
100 requests, ten minutes from the start of attestation, keyset expiry, AMD
certificate expiry or the CRL's next update. The pool holds up to eight idle
connections. Transport failures and supplier HTTP errors retire the connection.
The caller still receives the supplier's 4xx or 5xx response. A verification failure returns
502. The verifier sends each chat or media request at most once. It returns
502 for upstream redirects on chat, media and model discovery without
following the redirect or passing it on to the caller. It removes
supplier `x-kubetee-*` and `x-litellm-*` response headers and logs the pod,
signed release version, SNP measurement, host data, policy and chip ID on
admission.

The signed release document is cached and re-fetched every 60 seconds. It
admits a connection only while it is inside its own `not_after`, if it has
one, and within ten minutes of the last fetch that authenticated it
(`KUBETEE_TEE_MEASUREMENTS_MAX_STALENESS_SECONDS` can shorten that bound to
as little as 60 seconds, never lengthen it). Past either limit the verifier
fetches again before admitting anything and refuses when that fails. A signed
document with no active chip, or no release entry, is accepted and admits
nothing. An AMD SEV-SNP connection is also re-checked against the cached
document each time it is taken from or returned to the pool, without a
network call, and is closed once its chip, release, guest policy or TCB is no
longer admitted or the document is expired or stale.

A higher signed version in scope takes effect once its validity period
starts. A withdrawal, expired document or invalid content stops affected
admissions. A document for a different schema, role, TEE or runtime class,
a future document or an invalid signature leaves the current cache unchanged.
Refreshing the same version requires the same canonical digest.

- Production persists the highest applicable signed version and canonical
  SHA-256 digest by default in
  `/var/lib/gm-miner/kubetee/tee-measurements-version`. The file is protected
  by an OS lock across processes and updated with a unique temporary file,
  sync, and rename. Before granting access the verifier syncs the directory
  even if the expected file is already visible. The image provisions the
  directory for the `envoy` user.
  State survives process restarts within the same container. A fresh container
  starts from the pinned head unless it retains the directory. The initial pinned
  head is supplier-signed version 166 with digest
  `f20c22084ae4097cacbc8f8e5292249eb543af076f382e1df219f4e58c7ac887`. This
  bounds first boot as well as later restarts. A document below the stored
  version is refused, and the same version must have the same canonical
  digest. Signed withdrawals and expired documents also advance the stored
  head. A legacy decimal-only version file is read and upgraded when a signed
  document is next recorded.
- `KUBETEE_TEE_MEASUREMENTS_STATE_DIR` overrides the default directory. It
  must be an absolute path to an existing, readable and writable directory that survives
  a restart. An absent file starts at the pinned head. A malformed file or
  failed read or write suspends admission. The running process retains the
  signed head in memory and retries pending updates before the next fetch.
- With `KUBETEE_TEE_MEASUREMENTS_REQUIRE_NOT_AFTER=true`, a document without
  `not_after` cannot grant access. If a newer signed document omits the deadline
  and removes a chip or release, changes the guest policy or raises any TCB
  minimum, the verifier records its head and stops admissions. It does the
  same when it lacks a cached document for comparison, including on restart.
  A newer document that demonstrably preserves access leaves the current
  grant unchanged. Same-version digest conflicts still stop admission.

Each admitted AMD SEV-SNP connection has a receipt
(`gm.kubetee.snp-appraisal-receipt/1`): the attestation response as served,
the nonce sent, the connection's TLS leaf, AMD's CRL and the signed release
document. `kubetee_verify::snp_receipt::verify` repeats the admission checks
from a receipt alone, at the time the receipt records.

The verifier serves the following compiled model ids.

- Chat: `moonshotai/kimi-k3.1-pro-tee` at `POST /v1/chat/completions`.
- Image: `minimaxai/minimax-h3-image-tee` at `POST /v1/images/generations`,
  with a JSON request body.
- Video: `minimaxai/minimax-h3-tee` at `POST /v1/videos`, with a
  `multipart/form-data` request body. The `model` field must match the selected
  model.
- Video status and content: `GET /v1/videos/{id}` and
  `GET /v1/videos/{id}/content`. The id is one ASCII segment of 1–128 letters,
  digits, underscores, or hyphens.

All paths are query-free and require a single worker bearer credential from
Envoy. For chat and image generation, the request must have one
`application/json` content type and the body `model` must match the selected model.
Video creation requires exactly one text `model` field in the multipart body.
The verifier returns a local 4xx for unsupported requests.
The verifier allows 60 seconds to read and validate a request body of up
to 32 MiB. Uploads and model lists share four parser slots on blocking workers.
Waiting for a slot counts toward the upload or model-list deadline.
Chat, image and video uploads share a 256 MiB budget for request buffers.
Each upload reserves at least 1 MiB. If the buffer cannot fit, the verifier
returns 503 before dispatch. Each reservation lasts until the bytes are
dropped, including on cancellation. The verifier parses video forms in place.
It accepts up to 64 parts with CRLF delimiters and at most 32 headers totalling
16 KiB per part. Each part needs one `Content-Disposition: form-data` header
with one `name` and an optional `filename` for files. The model must be text.
Video status, video content and model discovery use an empty body.

The verifier builds a new request with the upstream host and the selected
credential. Chat and media can carry `content-type`, `accept`, `accept-encoding`,
`user-agent`, `anthropic-version`, `anthropic-beta` and `traceparent` from Envoy.
The HTTP client generates the message framing. Chat alone can map a valid
`x-gm-session-id` to `x-litellm-session-id` and negotiate `TE: trailers` when
explicitly requested. Supplier header filtering also applies to trailers.

The verifier streams media responses, including video content. It reads each
attestation and model-list response within 60 seconds, with a 2 MiB limit
on each of those two response types. Every forwarded request uses
an upstream TLS connection that passed SNP attestation and the signed release
checks above.

The verifier's `GET /v1/models` answer is KubeTEE's list narrowed to the chat,
image, and video model ids above. Discovery requires a complete 200 response
with a JSON `data` array. An empty array is valid. If present, `has_more`
must be `false` and `error` must be `null`. Every entry must have a
nonblank string `id`, including entries the miner filters out. Partial responses
and malformed lists return 502, and supplier 4xx and 5xx errors pass through.
Adding a target requires a new image build and the normal image-approval
process. The optional `--model` argument to
`gm-kubetee-verify-proxy --verify-once` accepts a single compiled id as
`--model ID` or `--model=ID`. The command checks the id locally and attests
the endpoint without querying the model list or sending an inference request.

`gmcli sources` prints this line for you, pre-filled, for every undeclared route
where declaring it would actually get you somewhere — one a worker already
serves, or any route under a provider you have no live offer under. It stays
quiet for a route whose provider is already declared and whose count is still
zero, because a second offer there changes nothing about why no worker qualifies.

**For a provider you have no offer under, declare before waiting for
`YOU SERVE: yes`.** The registry builds its probe set from the providers you
have offers for, so while a provider has no offer it is not probed and every one
of its routes reads `YOU SERVE: no` however your workers are configured.
Declaring one of them puts the provider into the probe set, which is what lets
the count move for **all** of that provider's routes — the probe is per provider,
not per route. It still has to reach the upstream before any count rises; a key
the upstream rejects leaves them all at zero.

Once the provider is probed, a `YOU SERVE: no` on one of its other routes is
telling you about that route rather than about the probe set: no worker of yours
currently qualifies for it. That is worth diagnosing (the causes are listed
below, and several are transient) rather than answering with another declare.
`gmcli sources` uses the same distinction to decide when to print the declare
line, from the offers it can see — it knows whether a provider is offered now,
not whether a probe has finished, so give a fresh declaration a cycle before
reading anything into its count.

Note that the current `declare-products` fan-out checks `upstream-model-echo`
but skips cloud-backed entries because its bulk request has no per-deployment
binding. Use `declare-product` for one qualified cloud route. Its canonical gm model id
also names the Azure deployment; the declaration has no separate deployment field.

To withdraw a route later, `gmcli undeclare-product --provider engy --model
glm-5.2`. The registry keeps the row for audit and re-declaring re-offers it.

## Why a route shows `YOU SERVE: no`

The count is how many of your workers are active, are on an approved image, and
carry that route in the capability the registry last probed for them. It is
evaluated when you ask, so revoking an image drops the count
immediately. It is a capability count, not final admission: if one
worker can serve two routes for the same buyer product, it is counted under both,
and only one of them will be routed. In rough order of frequency:

- **You have no live offer under that provider.** Not a fault: the registry
  only probes providers you have offers for, so a provider with no offer reads
  zero across all its routes no matter how the worker is configured. Declare any
  one of them to put the provider in the probe set; the causes below then decide
  whether the counts actually rise. This does **not** apply once the provider has
  an offer — from then on work through the causes below instead.
- The key is not set, or was set after your last deploy — run `gmcli set-api-keys`,
  then replace the worker's CVM as described in
  [Updating a running worker](../README.md#updating-a-running-worker).
- The worker has not been probed since it came up. Wait a cycle and re-check.
- The worker is on an image version the registry no longer approves — `gmcli
  worker list` shows each worker's status, last attestation, and image version
  with its standing (supported, deprecated, or revoked). A route added in a
  newer image cannot be served by a worker still running an older one.
- The worker was just restored from suspension; its supported-model list is
  cleared and repopulates on the next probe.

A zero is not by itself proof the key is missing, which is why `gmcli sources`
words it as "no worker of yours is currently serving" rather than blaming the key.

## Why a route might not appear at all

`gmcli sources` lists a route only when both the buyer product row and the route's
own row are active in the catalog and the buyer's retail block parses. If a route
you expect is missing, it has been withdrawn from the catalog rather than hidden
from you specifically — the table is self-scoped, but the *set* of routes is the
same for every miner.

If the command reports that the registry "does not publish sourcing routes yet",
your registry predates the endpoint; nothing on your side to fix.

If `gmcli sources` is not recognised at all, your CLI is older than v0.3.12.
Run `gmcli update`, or re-run the installer from the
[README](../README.md#quick-start).

### DeepInfra native image transport

The `deepinfra-native-images` image feature preserves native `/v1/inference/`
paths to the fixed DeepInfra TLS host without proxy retries. GM performs model
selection, request/response adaptation and pricing; the miner forwards the body
unchanged using the selected credential slot. Native image offers require a
newly built and approved image carrying this feature. Historical approved images
are not relabelled. Ordinary DeepInfra chat retains the OpenAI path rewrite.

### DeepInfra GLM-5.3, Flash and GLM-5.4

`deepinfra/zai-org/GLM-5.3` serves `zai/glm-5.3` (text only).
`deepinfra/zai-org/GLM-5.3-Flash` serves `zai/glm-5.3-flash` (text and images).
`deepinfra/zai-org/GLM-5.4` serves `zai/glm-5.4` (text and images).
These case-sensitive source IDs serve the ordinary buyer products.

Configure a DeepInfra key with `gmcli set-api-keys --deepinfra <key>`, deploy
the worker, then declare each offer using the commands above.
