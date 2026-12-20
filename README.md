# gm-miner

Miner image and CLI for the [gm](https://saygm.com) Bittensor subnet (netuid 28 mainnet, 482
testnet). Buyers point an existing OpenAI / Anthropic / Gemini SDK at the gm gateway and get
identical behavior; miners supply upstream API capacity and earn the spread. The gateway runs
inside an Intel TDX TEE so neither operators nor host machines see buyer content or miners'
upstream keys.

You bring your own provider API keys (Anthropic, OpenAI, Google, Chutes, Z.ai, Moonshot,
DeepInfra, KubeTEE, Engy, Moonmath, NEAR AI Cloud, or Bedrock/Foundry/Azure transport backends
behind the existing Anthropic/OpenAI routes) and your own funded
[Phala Cloud](https://cloud.phala.network) account. Transport capability is not registry
admission: Azure OpenAI chat completions and Foundry Messages are qualified only when the
image's `upstream-model-hop` feature and the registry's `upstream-model-echo` capability are
both present. Azure Responses is unqualified because its echo is the deployment name.
Bedrock serves registry-bound models through measured Mantle and Runtime adapters.
The registry selects the transport, model and region for each binding. The adapter verifies
the binding revision and upstream model identity before releasing content under the
canonical model name. Runtime requires current verification in all regions named by the
binding and checks that the inference profile routes only to those regions. See
[Bedrock operator requirements](BEDROCK_VERIFY_NOTES.md).

Direct Anthropic/OpenAI routes use
verified key slots enforced by the miner runtime. The `gmcli` tool
handles the full operator lifecycle from your laptop.

| Path | Description |
|---|---|
| `image/` | Miner container image with twelve provider routes (Anthropic / OpenAI / Gemini / Chutes / Z.ai / Moonshot / DeepInfra / KubeTEE / Engy / Moonmath / NEAR / Amazon Runtime) and an optional `benchmark` route to a synthetic upstream. Anthropic can target direct Anthropic, AWS Bedrock, or Microsoft Foundry; OpenAI can target direct OpenAI or Azure OpenAI. NEAR requests pass through an in-image verifier which attests the NEAR AI Cloud gateway and the model replicas behind it, then end-to-end encrypts each request to the attested model key. Chutes `-TEE` requests pass through an in-image verifier which admits the Chutes instance on verified TDX, GPU and measurement evidence and encrypts each request end to end to its attested key. KubeTEE chat and media requests pass through an in-image verifier which attests each upstream TLS connection before forwarding. Pinned to digest. At startup the entrypoint mints the data-plane RA-TLS certificate (one-shot), then runs the attestation server, optional NEAR, Chutes, KubeTEE, Bedrock Mantle and Bedrock Runtime adapters, and the Envoy data plane. |
| `cli/` | `gmcli` CLI (Rust + clap). Operator commands handle login, image registration, products, and prices. The image also uses its hidden `slot-env` command to derive upstream key slots inside the TEE. |
| `dstack/` | Docker Compose template for the miner workload; `gmcli deploy` renders it and submits it to Phala Cloud. |
| `docs/` | Operator-facing docs including reproducibility caveats. |

## Quick start

Three steps to a running miner, and one to hear from the registry.

1. **Install Phala CLI 1.2.1 or newer** (the miner deploys to Phala Cloud) and have a funded account:

   ```sh
   npm i -g phala
   phala login               # or set PHALA_API_KEY
   ```

   A new miner needs a funded Phala Cloud account — sign up at <https://cloud.phala.network> and
   create an API key (Dashboard → API Keys).

   New CVMs use the `dstack-0.6.5` OS image, manifest v3, and an ephemeral data disk.

2. **Install gmcli:**

   ```sh
   curl --proto '=https' --tlsv1.2 -LsSf \
     https://github.com/taostat/gm-miner/releases/latest/download/gmcli-installer.sh | sh
   ```

   The installer places the binary in `~/.cargo/bin` (or `CARGO_HOME`) and ensures that
   directory is on your `PATH`. To install a specific version, replace `latest/download` with
   `download/<tag>`, e.g. `https://github.com/taostat/gm-miner/releases/download/v0.1.0/gmcli-installer.sh`.

   To upgrade later:

   ```sh
   gmcli update
   ```

   That replaces the binary in place with the latest release and needs no login. Nothing warns
   you when your CLI is behind, so a documented command that reports `unrecognized subcommand`
   usually means an upgrade is due rather than a missing feature; `gmcli --version` confirms
   what you are on.

3. **Run the guided onboarding:**

   ```sh
   gmcli --network testnet init   # testnet (netuid 482)
   gmcli init                     # mainnet (netuid 28, default)
   ```

   `gmcli init` walks you through hotkey → login → provider keys → deploy → declare products,
   then offers optional payout-address and notification setup. It skips lifecycle steps already
   done.

4. **Get notified.** The registry sends notices when a worker is suspended or restored, or
   when the image version it runs is revoked. Set a channel in the last step of `gmcli init`,
   or follow [Get notified](#7-get-notified) later.

## Manual setup (advanced)

Prefer to run each step yourself? `gmcli init` just orchestrates these:

### 1. Register your hotkey

Your miner earns emissions under a Bittensor hotkey. Record it with `gmcli register-hotkey`.

**Bring-your-own (no btcli needed):** if you already registered the hotkey elsewhere (a browser
wallet, Bittensor explorer, or another machine), pass the ss58 address directly:

```sh
gmcli register-hotkey --hotkey-ss58 5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY
```

gmcli validates the SS58 checksum and reads the hotkey's UID directly from Substrate
at a finalized block. This does not invoke btcli or download the full metagraph.
An absent hotkey or failed chain lookup stops registration with an explanatory error.

**Assisted flow (requires btcli):** if you have not registered yet, omit `--hotkey-ss58` and
pass the btcli wallet and hotkey name. gmcli resolves the hotkey's ss58 from your local btcli
wallet, checks subnet membership directly through Substrate, and — when the hotkey isn't registered yet — prints the
exact `btcli subnet register` command for you to run. gmcli never signs an on-chain extrinsic
or touches your wallet keys; you run any wallet-signing command yourself:

```sh
gmcli register-hotkey --wallet miner --hotkey default
```

btcli is only needed for local wallet-name resolution in the assisted flow. The
bring-your-own path (`--hotkey-ss58`) has no btcli dependency.

### 2. Log in

Authenticate with Taostats (device-code OAuth). The browser opens automatically; pass
`--no-browser` to print the URL instead:

```sh
gmcli login
gmcli --network testnet login   # testnet
```

Credentials are stored in `~/.gmcli/config.json`.

### 3. Set your provider API keys

Your provider API keys (Anthropic, OpenAI, Google, Chutes, Z.ai, Moonshot, DeepInfra, KubeTEE,
Engy, Moonmath, NEAR) are baked into the miner container at
deploy time and stay inside the TEE — gm never sees them. Set the keys for whichever providers you
intend to serve:

```sh
gmcli set-api-keys --anthropic sk-ant-...
gmcli set-api-keys --openai sk-... --google AIza...
gmcli set-api-keys --chutes cpk-...
gmcli set-api-keys --zai zai-...
gmcli set-api-keys --moonshot sk-...
gmcli set-api-keys --deepinfra ...
gmcli set-api-keys --kubetee sk-...
gmcli set-api-keys --engy sk-...
gmcli set-api-keys --moonmath sk-...
gmcli set-api-keys --near near-...
```

Each flag replaces the stored value; omitted flags leave existing values intact.
See [the miner model sourcing matrix](docs/provider-model-support.md) to choose
where to source each model you want to provide.
For direct upstreams, each existing key flag also accepts up to 8 semicolon-separated keys. The
miner advertises opaque slot ids for those keys so the gateway can pick one per request:

```sh
gmcli set-api-keys --anthropic "sk-ant-a;sk-ant-b;sk-ant-c"
```

See [multi-key slots](docs/multi-key-slots.md) for the slot behavior and limits.

DeepInfra, Engy's GLM/Kimi routes, Moonmath, NEAR and KubeTEE are *sourcing*
upstreams: they serve buyer products under existing names rather than appearing
in the catalog under their own names. Engy's Qwen3.6 35B-A3B and Qwen3.8 27B are
instead buyer-visible products. Engy's `deepseek-v4.1-flash` is a source route for
the canonical `deepseek-v4.1-flash` buyer product. KubeTEE's verifier serves the
chat selector `moonshotai/kimi-k3.1-pro-tee` and the H3 image and video selectors
`minimaxai/minimax-h3-image-tee` and `minimaxai/minimax-h3-tee`. The precise model ids are listed in the
[miner model sourcing matrix](docs/provider-model-support.md). One model can have several such
routes and none of them is canonical. Setting a key configures the miner for that provider.
The registry publishes routes and checks worker eligibility. A single worker can serve only one route per model, so run two workers to use
two upstreams for the same model. Run `gmcli sources` to see the routes your registry currently
publishes, and read [sourcing routes](docs/sourcing.md) for setup and settlement details.

KubeTEE chat, image generation, and video requests pass through an in-image
verifier that attests each upstream TLS connection to `llm.kubetee.ai` before
sending requests on it. The verifier checks the selected model against its
closed chat, image, or video list and streams video content responses; see
[KubeTEE attestation verification](docs/sourcing.md#kubetee-attestation-verification).

The Gemini image-generation products `gemini-3.1-flash-lite-image` and
`gemini-3.1-flash-image` use Google's native
`POST /v1beta/models/{model}:generateContent` API. They are not OpenAI-compatible
chat routes. Their definitions are available on both networks, so pricing,
status, and catalog payloads can decode every image dimension. Select the
network whose offer you intend to change:

```sh
gmcli --network testnet declare-product \
  --provider gemini --model gemini-3.1-flash-image --discount-pct 5

gmcli --network mainnet declare-product \
  --provider gemini --model gemini-3.1-flash-image --discount-pct 5
```

Capability and health checks use a text-only Gemini request and do not generate
a paid image. See the [provider support
matrix](docs/provider-model-support.md) for the provider-side setup.

Azure OpenAI chat completions and Microsoft Foundry Messages forward the request body
unchanged through Envoy's existing TLS clusters. **Name each Azure or Foundry deployment
exactly the canonical gm model id**, such as `gpt-5.4` or `claude-opus-4-6`.
The image verifies through ARM that a catalog-named deployment X serves model X, with
format `OpenAI` for Azure OpenAI or `Anthropic` for Foundry, using exact ASCII comparison.
A mismatch blocks boot or takes the worker offline at the next 60-second deployment poll.
Non-catalog names are ignored by this binding check; a missing deployment is handled by
the registry's per-offer probe and the gateway's upstream 404 handling.

Cloud registration, recovery and declaration require registry capability
`upstream-model-echo`; deployment also requires the approved image feature
`upstream-model-hop`. These contract names are unchanged. The gateway checks each response's
model echo. Azure Responses still returns a typed JSON 400 because its echo identifies the
deployment name.

Bedrock Mantle serves Claude Messages in `us-east-1` with the approved
`bedrock-mantle-model-bindings-v1` image feature. Existing Mantle miners keep their
`--bedrock-region` and `--bedrock-api-key` settings and their Anthropic slot.
The Mantle adapter reads the registry's v1 snapshot, so it keeps serving whether or not
the registry publishes v2. The Runtime adapter reads only the v2 snapshot.

Bedrock Runtime serves Amazon Ergo through Chat Completions and Claude through Messages.
Use matching releases of `gmcli` and the approved `bedrock-runtime-bindings-v1` image.
The two Runtime credential variables bring the measured environment list from 30 to 32
entries and change the compose hash. To enable both APIs, configure a dedicated IAM user
and select Bedrock for Anthropic:

```sh
gmcli set-api-keys \
  --anthropic-upstream bedrock \
  --bedrock-runtime-access-key-id "$BEDROCK_RUNTIME_ACCESS_KEY_ID" \
  --bedrock-runtime-secret-access-key "$BEDROCK_RUNTIME_SECRET_ACCESS_KEY"
```

Omit `--anthropic-upstream` to leave the existing Anthropic selection unchanged.
The Runtime secret supplies the Amazon slot and, for Runtime-only Messages, the Anthropic
slot. With both credential sets, the v2 binding selects Mantle or Runtime per Messages
request. Runtime requests always use the Runtime credentials for signing.

Run `gmcli doctor` before deployment. It can send billable one-token probes.
Follow the [Bedrock Runtime setup checklist](docs/bedrock-runtime-setup.md) for a new Claude
Runtime miner.
See [Bedrock operator requirements](BEDROCK_VERIFY_NOTES.md) for permissions and regional
admission.

Azure OpenAI and Foundry each accept exactly one HMAC slot derived from their single cloud key;
all other slot ids return 421. Cloud keys cannot contain semicolons.

Configure Azure OpenAI with its endpoint, API key and account-scoped Reader credentials:

```sh
gmcli set-api-keys \
  --openai-upstream azure \
  --azure-openai-endpoint https://<resource>.openai.azure.com \
  --azure-openai-api-key <azure-api-key> \
  --azure-tenant-id <tenant> \
  --azure-subscription-id <subscription> \
  --azure-resource-group <rg> \
  --azure-client-id <appId> \
  --azure-client-secret <password>
```

For Foundry, use its Anthropic endpoint and separate Reader credentials:

```sh
gmcli set-api-keys \
  --anthropic-upstream foundry \
  --azure-foundry-endpoint https://<resource>.services.ai.azure.com \
  --azure-foundry-api-key <foundry-api-key> \
  --azure-foundry-tenant-id <tenant> \
  --azure-foundry-subscription-id <subscription> \
  --azure-foundry-resource-group <rg> \
  --azure-foundry-client-id <appId> \
  --azure-foundry-client-secret <password>
```

See [Foundry setup](docs/foundry-setup.md) for deployment creation prerequisites,
the creation API version, replacement procedure, and capture controls to clear.
The verifier reads ARM identities; it does not create or replace deployments.

Run `gmcli doctor` before deploying. It lists the bound account's ARM deployments
(name, format, model, version), flags every catalog-named mismatch, and sends one
1-token request per honestly named catalog deployment, printing the echoed model beside
the deployment name. Worker `backends` remain transport provenance; offers use the same
canonical `provider/model` as direct supply.


### 4. Deploy your miner

By default, the CLI selects the approved image for its own release, together with
its bundled deployment template. Publishing a newer image does not change what
an older CLI deploys. If that release is no longer supported, update gmcli first.
The rendered compose and pinned OS hashes are checked before creating a CVM;
incompatible explicit version/image selections fail at this preflight too.

Deploy creates a Phala Cloud CVM, verifies the deployed image hashes against the registry's
approved versions, and registers the worker — all in one step.

New workers created by `gmcli deploy` and `gmcli worker add` use the registry's default Phala KMS
contract. Pass `--kms-contract-id <id>` to either command to choose another non-expiring KMS
contract listed by the registry.

`gmcli deploy` and `gmcli worker add` support the registry-attested `tdx.small` (1 vCPU / 2 GiB)
and `tdx.medium` (2 vCPU / 4 GiB, the default) sizes.

**You need a funded Phala Cloud account.** Sign up at <https://cloud.phala.network> and create
an API key (Dashboard → API Keys). gmcli will prompt for it on the first deploy and save it for
later runs. Pass `--phala-api-key <key>` or set `PHALA_API_KEY` to skip the prompt.

Most miners deploy the gm-published image (no Docker build required):

```sh
gmcli deploy
```

For testnet:

```sh
gmcli --network testnet deploy
```

Deploy takes a few minutes. When it finishes it prints the `worker_id` and `app_id` and
suggests the next step.

To check everything is in order before deploying, run the preflight checklist:

```sh
gmcli doctor
```

### 5. Declare your products and prices

Tell the registry which models you serve and at what discount off retail. The discount sets your
payout: a 10% discount means you keep 90% of each per-Mtok dollar.

Fan one discount across the whole catalog. Bulk declaration checks the registry's
`upstream-model-echo` capability, retains direct/API-key providers, and explicitly skips
cloud-backed entries because the bulk wire request has no per-deployment binding. A single cloud
declaration requires that capability check. `gmcli deploy` separately checks the approved
image for `upstream-model-hop`; per-worker offer admission belongs to the registry.
The canonical model id also names the deployment; the
registry contract has no separate deployment-name field:

```sh
gmcli declare-products --discount-pct 5
```

Or filter to one provider:

```sh
gmcli declare-products --provider anthropic --discount-pct 5
gmcli declare-products --provider openai --discount-pct 10
```

If the selected provider uses Bedrock, Foundry or Azure, bulk declaration skips those offers and
explains that a binding is not sent by the bulk request. To declare a
single direct/API-key offer:

```sh
gmcli declare-product --provider anthropic --model claude-sonnet-4-6 --discount-pct 5
```

`--discount-pct` accepts a value in `[0, 99.90]` with up to two decimal places (e.g. `10.5`).
`0` means at retail; `99.90` is the cap (keeps per-request revenue strictly positive).

When the registry delays a price increase, `declare-product` and
`declare-products` print its activation deadline and finish successfully.
Your current price stays active until then, and routing reliability resets
when the higher price activates. Declaring another increase starts a new
deadline; declaring the active price or a lower price cancels the pending
increase. Older registries continue to accept declarations immediately.

Use the registry-owned source model for every admitted route; do not override it with a deployment
name. After the capability check, a cloud offer is declared exactly like its direct
counterpart; the registry decides whether each worker is eligible. Azure Responses remains
unqualified. Bedrock offers require a current registry model binding; AWS selector values are
read from the fixed registry endpoint and are not accepted from miner offers or caller headers.

Before anything is sent, both commands resolve the percentage into the absolute per-Mtok price
you would receive on **every dimension the product prices** — input and output, plus prompt
cache, audio, image and long-context rates where the model has them — print those figures, and ask you
to confirm. Dimensions a model does not price are not listed. Pass `--yes` to skip the prompt;
a non-interactive stdin skips it too, so scripted declarations keep working unchanged.

What is sent is the percentage, not those figures: the registry resolves them against its own
retail when it records the offer, so the printed numbers are "at current retail" and a retail
change in between moves what you are paid. The output says so, and `gmcli status` shows the
rate each standing offer is actually on.

To see the buyer products and the explicit capability/admission status for each route:

```sh
gmcli sources
```

These settle on the *buyer* product's retail less your discount, so the gap between that and what
the upstream charges you is your spread. See [sourcing routes](docs/sourcing.md).

### 6. Check your status

```sh
gmcli status
```

Shows your registration state and, for each declared product, whether it is offered and
eligible, plus the per-Mtok rate you will actually receive. A `Notify` line appears while no
verified notification channel is set.

### 7. Get notified

Choose a Discord, Telegram, Slack or HTTPS JSON webhook destination, written as an
[Apprise](https://github.com/caronc/apprise/wiki) URL:

- Discord webhook: `discord://<webhook_id>/<webhook_token>`
- Telegram bot: `tgram://<bot_token>/<chat_id>`
- Slack: `slack://<tokenA>/<tokenB>/<tokenC>`
- JSON webhook: `jsons://example.com/webhook`

Run this command, paste the URL, press Enter, then press Ctrl-D.

```sh
gmcli notifications set -
```

Replace `123456` with the six-digit code sent to your channel, then check its status.

```sh
gmcli notifications confirm 123456
gmcli notifications status
```

`set -` reads stdin until EOF, so the URL stays out of your shell history; gmcli never prints
or saves it. Setting a channel replaces the previous one. The code expires after 15 minutes;
run `set -` again for a new one. `gmcli status` reminds you while no verified channel is set,
and `gmcli notifications list` shows recent notices even without a channel. See the
[command reference](#command-reference) for `off` and `--digest`.

### 8. Monitor your earnings

```sh
gmcli earnings
```

Reads the selected registry's public earnings endpoint for your hotkey. Shows lifetime
served value in USD and the latest 10 finalized epochs with request counts and timestamps.
Amounts retain nano-dollar precision. These are served earnings, not on-chain payments or
profit; an empty history does not establish whether the hotkey is registered. No btcli
installation or live chain query is required.

## Managing multiple workers

The first `gmcli deploy` creates worker #1. To attach further capacity under the same hotkey,
use `gmcli worker add` with a distinct `--app-name`:

```sh
gmcli worker add --app-name gm-miner-2
```

List all workers, with the image version each one runs and whether the registry still
supports it:

```sh
gmcli worker list
```

Each worker gets an `image` line such as `v0.5.22 (supported)`,
`v0.5.21 (deprecated — grace ends epoch 26273)` or `v0.5.11 (revoked)`. A deprecated image keeps
serving until its grace epoch; a revoked one is not routed. To move a worker to a newer image,
see [Updating a running worker](#updating-a-running-worker). `unknown image (compose <hash>)` means the registry has no record of that
image; `not reported yet` means the worker has not reported its compose hash yet.
`standing ambiguous` means the registry has published that compose hash under more than one OS
image with different standings, and the worker list does not say which OS image the worker runs.

Remove a worker. This deregisters it from the registry, drops its local record, and then
deletes its Phala CVM with `phala cvms delete <app_id>`, using the same Phala credentials as
`deploy` (`--phala-api-key`, `PHALA_API_KEY` / `PHALA_CLOUD_API_KEY`, the saved key, or your
`phala` CLI login):

```sh
gmcli worker remove <worker_id>
```

Pass `--keep-cvm` to deregister only and leave the CVM running; the command prints the
`phala cvms delete` to run later. Without it, the command first checks that the `phala` CLI is
installed and that Phala Cloud accepts your credential (`phala whoami`), and stops before
changing anything if not. The CVM is never touched if the registry refuses the deregistration.
A CVM Phala Cloud reports as not found counts as deleted. If the delete fails, or gmcli has no
`app_id` recorded for the worker, the worker stays deregistered, the command prints the
`phala cvms delete` to run yourself, and exits non-zero. If the local record cannot be saved
after deregistration, the CVM is still deleted and the command reports both outcomes and exits
non-zero.

`<worker_id>` can also be the `app_id` or `--app-name` of a deploy that launched a CVM but
never registered; that record is dropped locally and its CVM deleted the same way. A deploy
that stopped before Phala reported an `app_id` leaves a record gmcli cannot delete a CVM for;
discard it with `--keep-cvm` and check `phala cvms list` for a CVM under that name.

## Updating a running worker

A running worker keeps the image and provider keys it was deployed with. A new gmcli release,
a new or rotated provider key, or a `deprecated — grace ends epoch N` line in
`gmcli worker list` each mean replacing the worker's CVM: gmcli does not change a running CVM
in place, and `phala deploy` cannot reuse a CVM name.

Start the same way in every case:

```sh
gmcli update              # deploy selects the approved image for this gmcli release
gmcli set-api-keys ...    # only if keys change
gmcli doctor
phala cvms list           # note the app_id of the CVM you are replacing
```

Your declared offers and prices belong to your hotkey, not to a CVM, so they carry over
unchanged. When rotating a key, keep the old key valid at the provider until the replacement
CVM is serving, then revoke it.

**Without a serving gap.** Add the replacement as a new worker, wait until `gmcli worker list`
shows it `active`, then remove the old one, which also deletes its CVM:

```sh
gmcli worker add --app-name <new-name>
gmcli worker list
gmcli worker remove <old_worker_id>
```

This works for worker #1 too: once it is removed, the oldest remaining worker becomes worker #1.

**Worker #1, under a new name.** Deploy under a new `--app-name`:

```sh
gmcli deploy --app-name <new-name>
```

The old CVM keeps serving until the new one passes hash verification. The deploy then moves
worker #1's registry entry (same `worker_id`, fresh node secret) to the new CVM, and the worker
serves nothing until the registry has attested and probed it and `gmcli worker list` shows it
`active` again. The old CVM keeps running, and billing, until you delete it by the `app_id` you
noted:

```sh
phala cvms delete <old_app_id>
```

Do not use `gmcli worker remove` for the old CVM. Worker #1's `worker_id` now points at the new
CVM, so removing it would deregister the worker you just deployed.

**Worker #1, in place.** Delete the CVM, then deploy under the same `--app-name` (omit the flag
if you never passed one; it defaults to `gm-miner-1`):

```sh
phala cvms delete <app_id>
gmcli deploy --app-name <same-name>
```

The worker is offline from the delete until the new CVM is attested and `gmcli worker list`
shows it `active`. gmcli reuses the worker's `worker_id` and node secret.

## Command reference

| Command | Description |
|---|---|
| `gmcli init` | Guided onboarding wizard: register hotkey → login → set keys → deploy → declare products → optional payout address → optional notifications |
| `gmcli login` | Device-code OAuth login; stores credentials in `~/.gmcli/config.json` |
| `gmcli register-hotkey` | Record the serving hotkey (`--hotkey-ss58` or assisted via btcli) |
| `gmcli deploy` | Full deploy: fetch approved image, launch Phala CVM, verify hashes, register worker |
| `gmcli set-api-keys` | Persist provider API keys and Bedrock Runtime IAM credentials (Anthropic, OpenAI, Google, Chutes, Z.ai, Moonshot, DeepInfra, KubeTEE, Engy, Moonmath, NEAR) |
| `gmcli declare-product` | Declare a single model offer with a discount |
| `gmcli declare-products` | Fan one discount across the catalog or one provider's slice |
| `gmcli undeclare-product` | Withdraw a single offer; re-declaring re-offers it |
| `gmcli undeclare-products` | Withdraw every standing offer (`--all`) or one provider's slice |
| `gmcli status` | Registration state + per-product eligibility and rates |
| `gmcli pricing` | Rank each offer against the eligible field on the scalar the gateway routes on |
| `gmcli sources` | List [sourcing routes](docs/sourcing.md), separating transport capability from current registry admission |
| `gmcli earnings` | Lifetime served earnings and recent finalized epochs from the registry |
| `gmcli notifications list` | Registry notifications, newest first with UTC times; `--limit` (1-100, default 20) and `--before <id>`, or `--all` (up to 1000); no channel setup needed |
| `gmcli notifications set <apprise-url>` | Set a channel and send a confirmation code; `--digest` opts in to future digests (delivery is not enabled in v1). Use `set -` to read the URL from stdin and keep it out of shell history; gmcli never prints or saves it |
| `gmcli notifications confirm <code>` | Verify the channel with its six-digit code (expires after 15 minutes) |
| `gmcli notifications status` | Channel fingerprint, verification/expiry state and delivery health, including auto-disable |
| `gmcli notifications off` | Remove the notification channel |
| `gmcli payout-address set <0x…>` | Request a coldkey challenge for a Base USDC address and print the exact `btcli wallet sign` command; gmcli never signs |
| `gmcli payout-address confirm <signature>` | Submit the coldkey signature returned by `btcli wallet sign` |
| `gmcli payout-address show` | Show the current payout address, any pending challenge and history |
| `gmcli doctor` | Preflight checklist (network, login, keys, Phala CLI + key, hotkey) |
| `gmcli check-streaming` | Show each worker's status and image, last successful attestation, any attestation error, recovery details and unverified key slots; each offered product's worker coverage and eligibility with ineligibility reasons and hints; and recorded gateway traffic by provider/model (TTFT, TPS, success percentage, requests). No requests are sent to workers. Amazon Runtime health uses the same registry view as other providers. |
| `gmcli update` | Upgrade gmcli in place to the latest release (no login required) |
| `gmcli worker add` | Attach a new Phala CVM as an additional worker |
| `gmcli worker list` | List workers with per-worker status, last attestation, and image version (supported, deprecated with its grace epoch, or revoked) |
| `gmcli worker remove` | Deregister a worker and delete its Phala CVM (`--keep-cvm` keeps it) |

All commands accept `--network testnet|mainnet` (default: mainnet). The selection is sticky:
pass it once and every later command targets it until you pass a different one. `--testnet` is
shorthand for `--network testnet`.

## Configuration

Config is stored in `~/.gmcli/config.json` (mode 0600). To use a different directory:

```sh
GMCLI_CONFIG_DIR=/path/to/dir gmcli login
```

The `GM_REGISTRY_URL` env var overrides the registry API URL for a single run without
persisting it. Stored login tokens are sent only to the registry they were issued for,
over https (plain http only to localhost); to use a different registry, run
`gmcli login --api-url <url>` for it first.

## Troubleshooting

**`gmcli doctor` is the first diagnostic step.** It prints a green/red checklist of everything
deploy needs and names the command that fixes each red item.
For Bedrock Runtime, doctor reports regional eligibility and model probe results.
See [Bedrock operator requirements](BEDROCK_VERIFY_NOTES.md).

| Symptom | Fix |
|---|---|
| "no provider keys" on deploy | `gmcli set-api-keys --anthropic <key>` |
| "no Phala credential" | Set `PHALA_API_KEY` or run `gmcli deploy` and paste the key at the prompt |
| "no credit balance" from Phala | Top up at <https://cloud.phala.network> (Dashboard → Deposit) |
| "hotkey isn't registered" | Run `gmcli register-hotkey`, then re-deploy |
| "a Phala CVM named '…' already exists" on deploy | The worker is still running; see [Updating a running worker](#updating-a-running-worker) |
| Foundry miner restart-loops right after deploy | Azure attached an Application Insights connection to the resource; delete it — see [Foundry setup](docs/foundry-setup.md) |
| Bedrock Runtime doctor check fails | Follow the [Bedrock Runtime setup checklist](docs/bedrock-runtime-setup.md) |
| Token expired prompt on every command | Run `gmcli login` to refresh |
| Wrong network (testnet vs mainnet) | Pass `--network mainnet` or `--network testnet` |

## Releasing

The release pipeline is driven by [`dist`](https://opensource.axo.dev/cargo-dist/) and lives
in `.github/workflows/release.yml`. Configuration is in `dist-workspace.toml`.

A release is triggered by pushing a **version tag** matching `v<major>.<minor>.<patch>` (e.g.
`v0.1.0`). The tag's version must match the workspace `version` in `Cargo.toml`. On a tag push,
the workflow cross-builds `gmcli` for all configured targets, generates the shell installer, and
publishes a GitHub Release with the artifacts and checksums.

To cut a release:

```sh
# 1. Bump `version` under [workspace.package] in Cargo.toml, in a PR. Merge it.
# 2. From an up-to-date main:
./scripts/release.sh              # or --dry-run to see what it would tag
```

`release.sh` reads the version out of `Cargo.toml` and tags that — you never type it. It
refuses to run off `main`, on a dirty tree, when `main` is behind `origin`, or when the tag
already exists, and asks before pushing.

Do not hand-tag. `dist` rejects a tag that does not match the workspace version, and every
failed release in this repo has been exactly that: `v0.3.11-dev`, `v0.3.12-dev`, `v0.3.13-dev`,
`v0.3.14` and `v0.3.14-dev` were all pushed against a stale `Cargo.toml`, published nothing, and
went unnoticed because a failed release looks the same as no release. A burned tag cannot be
reused either, since deleting a published tag rewrites a public ref — bump to the next version
instead.

The `release` workflow also runs in dry-run mode on pull requests, so changes to the pipeline
are validated before merge without publishing.

`release.yml` is autogenerated by `dist`. Its `uses:` actions are hand-pinned to commit SHAs
to satisfy the repo's `zizmor`/`actionlint` checks. Re-running `dist init` or `dist generate`
overwrites the file and resets those pins — re-pin every `uses:` line afterwards (see the note
at the top of `release.yml`).

## License

Apache-2.0.
