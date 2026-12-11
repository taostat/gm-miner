# Sourcing routes: the upstreams that can serve a buyer product

A **buyer product** is what a buyer asks for — `zai/glm-5.2`, `anthropic/claude-sonnet-4-6`.
A **route** is how your worker fulfils it: which host it calls, with which key.

One buyer product can have several routes, and none of them is the canonical one.
`zai/glm-5.2` is the open GLM weights; Z.ai runs an API for them, and so do
DeepInfra, Engy, KubeTEE, Moonmath and NEAR. The product id names the model, not the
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
| `qwen/qwen3.5-397b-a17b-tee` | `chutes/Qwen/Qwen3.5-397B-A17B-TEE` | `llm.chutes.ai` | `--chutes` |
| `qwen/qwen3.6-27b-tee` | `chutes/Qwen/Qwen3.6-27B-TEE` | `llm.chutes.ai` | `--chutes` |
| `deepseek/deepseek-v3.2-tee` | `chutes/deepseek-ai/DeepSeek-V3.2-TEE` | `llm.chutes.ai` | `--chutes` |
| `deepseek/deepseek-v4-flash-0731-tee` | `chutes/deepseek-ai/DeepSeek-V4-Flash-0731-TEE` | `llm.chutes.ai` | `--chutes` |
| `google/gemma-4-31b-turbo-tee` | `chutes/google/gemma-4-31B-turbo-TEE` | `llm.chutes.ai` | `--chutes` |
| `moonshot/kimi-k2.6-tee` | `chutes/moonshotai/Kimi-K2.6-TEE` | `llm.chutes.ai` | `--chutes` |
| `moonshot/kimi-k3-tee` | `chutes/moonshotai/Kimi-K3-TEE` | `llm.chutes.ai` | `--chutes` |
| `amazon/ergo-1.0-tee` | `chutes/Amazon-FMR/Ergo-TEE` | `llm.chutes.ai` | `--chutes` |
| `mistral/mistral-nemo-instruct-2407-tee` | `chutes/unsloth/Mistral-Nemo-Instruct-2407-TEE` | retired by Chutes (2026-10-28) | `--chutes` |
| `zai/glm-5.1-tee` | `chutes/zai-org/GLM-5.1-TEE` | `llm.chutes.ai` | `--chutes` |
| `zai/glm-5.2-tee` | `chutes/zai-org/GLM-5.2-TEE` | `llm.chutes.ai` | `--chutes` |
| `zai/glm-5.2` | `deepinfra/zai-org/GLM-5.2` | `api.deepinfra.com` | `--deepinfra` |
| `zai/glm-5.3` | `deepinfra/zai-org/GLM-5.3` | `api.deepinfra.com` | `--deepinfra` |
| `zai/glm-5.3-flash` | `deepinfra/zai-org/GLM-5.3-Flash` | `api.deepinfra.com` | `--deepinfra` |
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
| `qwen/qwen3.6-35b-a3b` | `engy/qwen3.6-35b-a3b` | `api.engy.ai` | `--engy` |
| `qwen/qwen3.8-27b` | `engy/qwen3.8-27b` | `api.engy.ai` | `--engy` |
| `ornith/ornith-1.5-397b` | `engy/ornith-1.5-397b` | retired by Engy | `--engy` |
| `zai/glm-5.3` | `engy/glm-5.3` | `api.engy.ai` | `--engy` |
| `zai/glm-5.3-flash` | `engy/glm-5.3-flash` | `api.engy.ai` | `--engy` |
| `zai/glm-5.2-tee` | `kubetee/z-ai/glm-5.2` | `llm.kubetee.ai` | `--kubetee` |
| `zai/glm-5.3-flash-tee` | `kubetee/z-ai/glm-5.3-flash` | `llm.kubetee.ai` | `--kubetee` |
| `zai/glm-5.3-tee` | `kubetee/z-ai/glm-5.3` | `llm.kubetee.ai` | `--kubetee` |
| `minimax/h3` | `kubetee/minimax/h3` | retired by KubeTEE (2026-11-03) | `--kubetee` |
| `minimax/h3` | `engy/MiniMax-H3` | `api.engy.ai` (`/v2/video_generation`) | `--engy` |
| `qwen/qwen3.8-flash-next` | `kubetee/qwen/qwen3.8-flash-next` | retired by KubeTEE | `--kubetee` |
| `deepseek/deepseek-v4-flash-0731` | `kubetee/deepseek/deepseek-v4-flash-0731` | retired by KubeTEE (2026-09-24) | `--kubetee` |
| `deepseek/deepseek-v4.1-flash-tee` | `kubetee/deepseek/deepseek-v4.1-flash` | `llm.kubetee.ai` | `--kubetee` |
| `deepseek/deepseek-v4.1-flash-1017-tee` | `kubetee/deepseek/deepseek-v4.1-flash-1017` | `llm.kubetee.ai` | `--kubetee` |
| `moonshot/kimi-k3-tee` | `kubetee/moonshotai/kimi-k3` | `llm.kubetee.ai` | `--kubetee` |
| `moonshot/kimi-k3.1-pro-tee` | `kubetee/moonshotai/kimi-k3.1-pro` | `llm.kubetee.ai` | `--kubetee` |
| `mistral/mistral-large-4-tee` | `kubetee/mistralai/mistral-large-4` | retired by KubeTEE (2026-11-03) | `--kubetee` |
| `ornith/ornith-1.5-397b-tee` | `kubetee/ornith/ornith-1.5-397b` | retired by KubeTEE (2026-11-03) | `--kubetee` |
| `xiaomi/mimo-v2.6-pro-ultraspeed-tee` | `kubetee/xiaomi/mimo-v2.6-pro` | `llm.kubetee.ai` | `--kubetee` |
| `bfl/flux.2-klein-4b` | `kubetee/black-forest-labs/flux.2-klein-4b` | `llm.kubetee.ai` | `--kubetee` |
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

### FLUX.2 Klein image generation

`flux.2-klein-4b` is the buyer product. KubeTEE serves it using its
OpenAI-compatible `POST /v1/images/generations` endpoint and the source model
id shown in the route table. The existing `--kubetee` key and Envoy route carry
the request; no separate image key or model-specific miner transport is needed.
The buyer price is per generated image.

The KubeTEE source route remains disabled until workers using the no-retry
image route are the only eligible KubeTEE workers. Older miner images use a
retrying catch-all route, which can replay a paid generation after a reset.
After the updated image is deployed and older workers are excluded, activate
the KubeTEE registry route and miners can declare it with
`gmcli declare-product --provider kubetee --model black-forest-labs/flux.2-klein-4b --discount-pct <pct>`.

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
gmcli declare-product --provider engy --model ornith-1.5-397b --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.2 --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.3 --discount-pct 5
gmcli declare-product --provider deepinfra --model zai-org/GLM-5.3-Flash --discount-pct 5
gmcli declare-product --provider deepinfra --model moonshotai/Kimi-K3 --discount-pct 5
gmcli declare-product --provider deepinfra --model deepseek-ai/DeepSeek-V4-Flash-0731 --discount-pct 5
gmcli declare-product --provider deepinfra --model deepseek-ai/DeepSeek-V4.1-Flash --discount-pct 5
gmcli declare-product --provider deepinfra --model Qwen/Qwen3.6-35B-A3B --discount-pct 5
gmcli declare-product --provider deepinfra --model Qwen/Qwen3.8-27B --discount-pct 5
gmcli declare-product --provider deepinfra --model openai/gpt-oss-20b --discount-pct 5
gmcli declare-product --provider kubetee --model z-ai/glm-5.2 --discount-pct 5
gmcli declare-product --provider kubetee --model z-ai/glm-5.3 --discount-pct 5
gmcli declare-product --provider kubetee --model z-ai/glm-5.3-flash --discount-pct 5
gmcli declare-product --provider kubetee --model deepseek/deepseek-v4.1-flash --discount-pct 5
gmcli declare-product --provider kubetee --model black-forest-labs/flux.2-klein-4b --discount-pct 5
gmcli declare-product --provider near --model z-ai/glm-5.3-flash --discount-pct 5
gmcli declare-product --provider moonmath --model glm-5.2 --discount-pct 5
gmcli declare-product --provider moonmath --model kimi-k3 --discount-pct 5
```

### NEAR attestation enforcement

When a NEAR key is present, the image starts and supervises the co-located
verifier. It sends every NEAR request to the NEAR AI Cloud gateway
(`cloud-api.near.ai`) as an E2EE v4 envelope. There is no plaintext NEAR path:
when encryption cannot be done, the request fails closed.

NEAR routes run in attested NEAR enclaves. The miner (the account owner)
cannot see or change traffic: every request is sealed with E2EE v4 to a model
key that the verifier checked itself, and only answers authenticated under
that key come back.

Each TLS connection to the gateway is attested before use. The gateway's
certificate must chain to a WebPKI root and be valid for `cloud-api.near.ai`.
The verifier then fetches `/v1/attestation/report` with a fresh nonce on that
connection, and the gateway's Intel TDX quote must bind its signing key, the
live TLS public key and the nonce. Its RTMR3 event log must replay to the
quote from dstack runtime events only, each digest recomputed from its name and
payload, with app-id, compose-hash, instance-id, os-image-hash and key-provider
each recorded once in that order (replicas and compose-managers alike). The
key provider must be NEAR's dstack KMS, named by its root public key, since that
KMS derives each app's keys, the model key included. Its compose must match
MRCONFIGID, and its app id is pinned. The connection retires when the gateway's
Intel collateral expires.

The gateway's compose and boot measurements are not pinned, and NEAR's ingress
instances share one TLS certificate and private key, so a fresh quote from one
instance also vouches for a connection to another. Both are NEAR trust: abusing
either takes NEAR's TLS private key or a NEAR-signed workload. Buyer content
stays sealed to the verified model key either way; what such a gateway would
see is the NEAR API key.

NEAR checks request nonces per proxy process, so a gateway could run one sealed
request on two replicas holding the model key and choose which answer to return.
Both answers are genuine outputs of the pinned model for the buyer's request;
the gateway cannot alter either or substitute another model. Choosing between
them is NEAR trust. The verifier receives one answer and one completion id, so
it cannot see the other execution; it would show only as a second charge on the
miner's NEAR account.

When a model key must be verified, one connection per model fetches the report
with the model replicas; the others ask for the gateway evidence alone and
reuse that verdict. A replica's key is accepted only if all of these hold:

- it is the model's pinned key. The quote binds a key but not its model;
  NEAR's KMS derives each model's key from the pinned KMS root, the pinned
  launcher app id and the model's name, so every replica of a model presents
  one known key and another model's proxy on the same TD cannot present it;
- its TDX quote binds that key, its TLS fingerprint and the nonce;
- its RTMR3 log replays to a pinned model-launcher app id and a reviewed
  launcher compose;
- its MRTD, RTMR1 and RTMR2 match a reviewed OS image;
- its compose-manager quote comes from the same TD, records the same RTMR3
  instance id, and binds its actions and the nonce;
- its compose-manager action log passes the reviewed deployment allow-list
  (below);
- NVIDIA NRAS returns a signed, nonce-bound verdict for every GPU listed in
  its evidence.

Model identity, the engine behind the proxy and the GPU binding rest on NEAR's
signed deployment pipeline: a cosign-checked compose-manager deploys the model
services after boot and records each action in a log that its quote binds. gm
checks that log against a reviewed allow-list. The action log is not measured
into RTMR3, and any container with access to `dstack.sock` can request a
quote, so the check is a monitor for drift in NEAR's deployments. NEAR records
a deploy before it runs and never records the outcome, so a failed rollout can
leave the previous proxy serving. Output decrypted in the same read as an
authenticated abort is not relayed.

`attestd/references/near/compose-allowlist.json` is emitted offline by
gm-provider-audit from the reviewed compose files and compiled into the image
like the other pins. It classifies each reviewed compose version as serving or
utility and names each model's key-holding proxies. A replica passes only if:

- every action in its log is a known kind, and every deployed or staged
  version is reviewed;
- for each key-holding proxy the log touches, the newest touching action
  brought up a version reviewed to serve the model through that proxy, and
  the log touches at least one.

Restarts, prunes of stopped containers and unused images, and evictions of a
model's cached weights do not change which version runs the proxy, so they are
accepted. The engines and routers behind the proxy are recorded in the
reference; attestd checks the key-holding proxy only.

The replica list comes from NEAR's attested gateway. The verifier checks every
replica the gateway reports and uses the model's pinned key only if every
reported replica presenting it passes. A replica presenting another key, or an
incomplete entry, fails only itself; an entry presenting no readable key fails
the report. The completeness of that list is NEAR trust, and NEAR's evidence
carries no independent replica inventory to compare it with.

NRAS confirms that each submitted GPU is genuine, runs in confidential-computing
mode, meets NVIDIA's policy and answered this nonce. The binding of those GPUs
to the replica's TD is NEAR trust: their nonce is the request nonce that every
replica in the report shares, and the evidence carries no per-replica GPU
inventory.

A key is used only while it has not been revoked. Verified keys are cached per
model for ten minutes, or until the earliest Intel collateral or NVIDIA verdict
behind them expires if that is sooner, checked on both the monotonic and the
wall clock. When NEAR answers 421 for the pinned key, the verified key is
dropped and the request fails with 503 without being replayed; requests still
being sealed to it are resealed after the key is verified again. A failed
replica verification is shared with the requests waiting on it, and for five
seconds new requests fail with it without connecting.

Each request is sealed to the verified key with a fresh client key. The outer
request carries only the model, the ciphertext and, for chat, the stream flag.
Its headers are `X-Model-Pub-Key` and `x-no-aliasing: true`. The buyer's body
must name the same model as the route, and the outer model, inner model and
attested model are all that one name. A request whose sealed envelope would
exceed the gateway's 25 MiB body limit gets 413 before any connection is used.

Only authenticated frames are decrypted and returned. A stream is answered
only once its first frame decrypts: a model abort before any output becomes an
HTTP error with the abort's status (400, 413, 422, 429 and 5xx; others 502).
A stream must end with the model's signed end frame, and usage is released
only with it. The latest
final usage, whether a usage-only chunk or the counts on a single-choice
answer's last delta, stays held across chunks that generate no tokens, such as
a web search result or an iteration-limit finish. With several choices only the
aggregate usage chunk counts, and running usage may not fall within a choice. Plaintext
events, an unencrypted body, a frame for another request, or a model mismatch
fail the response. NEAR's unencrypted ids, usage and error bodies are never
forwarded: an error status passes through with a gm-authored body; a 402 for a request
whose hold exceeds what the account or API key has left becomes 503, since a
smaller request could still pass, while every other 402 reads as an exhausted
account; a refusal of a model the account may not use, or of one NEAR now
treats as an alias, becomes 404, which the gm gateway reroutes as this route
lacking the model; NEAR's refusal of a sealed request timestamp outside its
five-minute window becomes 503, since it is clock skew on this host or NEAR's,
and is logged as such;
a refusal
for exceeding the model's context window keeps the code
`context_length_exceeded`, a 429 keeps a `Retry-After` of at most 300 seconds, and a 2xx or 3xx other than 200 becomes
502.

When a chat's authenticated end arrives, the verifier schedules a fetch of
NEAR's signed receipt. The receipt names the model and hashes the request and
response; it names no completion, so it counts as this completion's only when
one of its well-formed hashes matches the bytes the verifier sent or received. If such a
receipt verifies under the model key and names another model or other request
bytes, that key is revoked for the process. Any other receipt is logged as
unverified.

Connections follow the shared pool rules:

- up to eight idle connections per model, reusable for ten minutes from the
  start of attestation and up to 100 requests;
- each idle period is limited to 90 seconds;
- errors, timeouts, cancellations and early body drops close the connection;
- a connection returns to the pool only after its answer authenticates;
- one 512 MiB budget covers request bodies with their sealing buffers until
  the request is sent, and complete responses with half again for their
  decrypted copy until delivered; a request that cannot reserve its share,
  including a complete response's first MiB before dispatch, gets 503 without
  reaching NEAR;
- a request that was never written, or whose connection or key expired or
  key was revoked while it was sealed, is resealed once on a freshly attested
  connection;
- the attestation fetch has a 120-second deadline and a 16 MiB limit;
- inference has an 1800-second deadline.

`gm-near-verify-proxy --verify-once [--model M] [--connect-ip IP]` attests
the gateway and every replica without sending inference, and logs each
replica's result. It succeeds when a key qualifies, and reports partial
approval when replicas presenting other keys failed. It needs no API key.

The verifier covers `POST /v1/chat/completions` for `near/Qwen/Qwen3.8-27B`
and `near/z-ai/glm-5.3-flash`, and `POST /v1/images/generations` for
`near/black-forest-labs/FLUX.2-klein-4B`. The registry's `GET /v1/models`
capability check is answered locally from that compiled list. The registry's
one-token balance check takes the full encrypted path.

The model list, model keys, gateway identity and every pinned measurement are
compiled into the measured miner image. When NEAR redeploys its launcher or OS
image, requests fail closed until a new image with the reviewed values is built and
approved through the registry image-approval process.

A model key changes only when NEAR rotates its KMS root or the launcher app id,
both pinned, so the same change already fails every request closed at the
key-provider or app-id check. To re-derive the keys, review and pin the new KMS
root or app id, then run `gm-near-verify-proxy --verify-once --model M` for each
model. Each rejection names the key the replica presents ("replica key K is not
NEAR's key for M"). Every replica of a model must present the same key. Pin
that key in `MODEL_KEYS` (`attestd/src/near_verify/evidence.rs`), run
`--verify-once` again until each model verifies, and build and approve the new
image the same way.

### Chutes TEE verification

With a Chutes key set, the image runs a co-located Chutes verifier, and every
`chutes/...-TEE` request for a confidential product is served through it. Before the first request to a
chute, the verifier fetches Chutes' signed evidence for the instances Chutes
offers under a fresh nonce and admits an instance when:

- its Intel TDX quote verifies at `UpToDate` TCB with the debug bit clear;
- the quote's `report_data` binds that nonce to the instance's end-to-end
  encryption key, and binds the key of the certificate that signed the evidence;
- its MRTD and runtime RTMR0-3 match a VM release Chutes publishes, from the
  measurement list compiled into this image;
- NVIDIA's attestation service verifies its GPUs under the same nonce.

Each request is then encrypted end to end to an admitted instance's key and
sent through Chutes' encrypted invocation endpoint; the response is released
only after it authenticates under the per-request key. Admissions are reused
for up to 15 minutes, within the evidence's own validity. While a chute has
served a request within that time, the verifier renews its admission in the
background about five minutes before it expires, so requests keep being served
from the current admission while Chutes' shared evidence rate limit is reached. Chutes routes whose
model id does not end in `-TEE`, and `-TEE` requests the gateway marks with
`x-gm-ordinary: 1` because they serve a non-confidential product, use the direct
HTTPS path to `llm.chutes.ai`.

The verifier's chute list and measurement references are compiled into the
measured image, so a new Chutes model or VM release is admitted after a new
image build and the normal image-approval process.

### KubeTEE attestation verification

With a KubeTEE key set, the image runs a co-located KubeTEE verifier, and every
KubeTEE chat request is served through it. The verifier keeps a small pool of
keep-alive TLS 1.3 connections to `llm.kubetee.ai`. Each connection is attested
before serving inference: the verifier requests a quote for a fresh nonce on
that connection and requires

- the nonce echoed back exactly;
- a `kubetee.attestation.v1` keyset that names this connection's serving key
  for `llm.kubetee.ai` and has not expired, and a binding statement over that
  keyset's digest and the nonce (the `kubetee.attestation.v1` specification
  §4-5). A response without the v1 `keyset` and `bindings` fields is refused;
- the Intel TDX quote verifying at `UpToDate` TCB with the debug bit clear;
- the quote's `report_data` equal to SHA-256 of that statement, zero-padded to
  64 bytes;
- the CC event log replaying to the quote's RTMR0-3;
- KubeTEE's TLS-possession proof naming this connection's certificate, with
  that certificate's key signing the nonce.

An attested connection carries one request at a time and is renewed after ten
minutes from the start of attestation or 100 requests, or when its quote-bound
keyset expires. The verifier retains up to eight idle connections within these
limits. A connection that fails or closes is retired and the next request
attests a new one. Successful attestation is required to serve a request;
verification failures return a 502. Each chat request is sent at most once.
The supplier's `x-kubetee-*` and `x-litellm-*` response headers are removed
before the response leaves the worker. The verifier logs the replica's pod name
and measured registers (MRTD, MRCONFIGID, RTMR0-3) for each attested
connection.

The verifier serves only the chat models compiled into the image:
`z-ai/glm-5.2`, `z-ai/glm-5.3`, `z-ai/glm-5.3-flash`,
`deepseek/deepseek-v4.1-flash`, `deepseek/deepseek-v4.1-flash-1017`,
`moonshotai/kimi-k3`, `moonshotai/kimi-k3.1-pro` and `xiaomi/mimo-v2.6-pro`. Envoy answers a chat request for any other KubeTEE model
with 400, and the verifier refuses a request whose body names a model other than
the one selected. Image generation keeps its direct route. Its `GET /v1/models`
answer is KubeTEE's own list narrowed to those chat models and the image model
`black-forest-labs/flux.2-klein-4b` served by the direct route. Discovery does not establish registry admission. Each attestation
and model-list response is read within 60 seconds, body included. Adding a
KubeTEE chat model requires a new image build and the normal image-approval
process.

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

### DeepInfra GLM-5.3 and Flash

`deepinfra/zai-org/GLM-5.3` serves `zai/glm-5.3` (text only).
`deepinfra/zai-org/GLM-5.3-Flash` serves `zai/glm-5.3-flash` (text and images).
These case-sensitive source IDs serve the ordinary buyer products.

Configure a DeepInfra key with `gmcli set-api-keys --deepinfra <key>`, deploy
the worker, then declare each offer using the commands above.
