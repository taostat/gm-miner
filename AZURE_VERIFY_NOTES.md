# Azure OpenAI Owner-Capture Verification

## One implementation, two callers

The checks live in the `gm-azure-verify` workspace crate (`azure-verify/`), and both callers run *that* code:

- `attestd` runs it inside the CVM as a fail-closed boot gate, and then periodically.
- `gmcli doctor` runs it on the operator's machine as a preflight, before a CVM is paid for.

The two cannot drift, which is the reason for the crate. A doctor `[ok]` is a promise the boot gate keeps; a doctor `[!!]` names the same violation the enclave would refuse to boot on, with the same `az` command to clear it. The only difference is where the sweep stops: `AzureVerifier::audit_target` collects *every* finding so doctor can print them all at once, and `verify_target` — what `attestd` calls — collapses that same audit into the gate's pass/fail, where any one finding is fatal. Doctor audits the credentials verbatim, exactly as `render_env_file` ships them into the CVM, and issues read-only ARM requests just as the enclave does.

With no Azure-backed upstream selected, doctor prints no Azure line at all: the check is skipped, not failed.

### Complete reads and findings

The audit records confirmed findings and continues reading ARM where possible so `gmcli doctor` can report all observed items. If a later request fails, the audit keeps findings already recorded and marks the sweep incomplete. When no finding was observed, the request failure remains a transient verification error.

Paged reads return the items already received together with any later paging failure. The caller assesses those items before handling the incomplete-read result. A deployment whose RAI policy could not be read is left unjudged, and the sweep cannot count as successful. A capture sweep succeeds only when every required account and project read, deployment read, and referenced RAI policy read completes.

## Startup gate and continuous verification

When `OPENAI_UPSTREAM=azure` or `ANTHROPIC_UPSTREAM=foundry`, `image/start.sh` first runs `gm-miner-attestd --verify-azure-once` as a blocking gate. Both accounts are verified when both are configured; either failing is fatal. Envoy is not rendered, RA-TLS is not provisioned, and no serving process is started until that one-shot verification exits successfully. A verification failure exits the container non-zero so the runtime restarts it.

The gate fails closed if:

- `AZURE_OPENAI_ENDPOINT` is not `https`, contains userinfo, or is outside the allowed Azure suffixes: `.openai.azure.com`, `.services.ai.azure.com`, `.cognitiveservices.azure.com`.
- ARM cannot read the bound `Microsoft.CognitiveServices/accounts/{name}` resource, where `{name}` is the leftmost endpoint host label.
- The ARM account `kind` is not `OpenAI` or `AIServices`.
- `properties.customSubDomainName` is missing or does not match the configured endpoint account label.
- `properties.endpoint` does not use HTTPS or its account label differs from the bound custom subdomain. Azure may advertise its classic endpoint suffix while serving Foundry on `services.ai.azure.com`.
- `properties.raiMonitorConfig` is non-null.
- `properties.userOwnedStorage` is non-null and non-empty.
- Every deployment whose **name** is one of the adapter's known catalog ids must
  have `properties.model.name` equal to that deployment name and
  `properties.model.format` equal to `OpenAI` (Azure OpenAI) or `Anthropic`
  (Foundry), using exact ASCII comparison. Name deployments exactly the canonical
  gm model id, such as `gpt-5.4` or `claude-opus-4-6`. A catalog-named mismatch is
  definitive: boot refuses to serve and a periodic observation takes the worker
  offline. Non-catalog names are ignored by this binding check. A missing
  deployment is not attestd's concern: registry per-offer probes and the gateway
  handle the upstream 404. `version` is retained as observed ARM evidence.
- For Azure OpenAI, a non-Anthropic-format deployment references a Responsible AI policy whose `properties.mode` is not `Asynchronous_filter` or legacy `Deferred`. `Blocking`, `Default`, an absent mode, or a deployment with no `properties.raiPolicyName` fails verification. Anthropic-format deployments are excluded because Azure's RAI filter does not govern them.
- Each Azure OpenAI RAI policy must use the field allowlist described below. Policy checks include the returned ARM resource envelope, `properties.mode`, `basePolicyName`, `type`, and `contentFilters`. If `properties.format` is present, it must be `ContentFilters`; other values fail. Content filters may contain the four standard harm categories (`Hate`, `Sexual`, `Violence`, `Selfharm`) with `Prompt` or `Completion` source, a `Low`/`Medium`/`High` severity, and boolean `enabled` and `blocking` values. The `Jailbreak` filter is allowed when enabled on `Prompt`, with either `blocking` value. Enabled completion-side `Protected Material Text` is allowed with `blocking: true`; enabled completion-side `Protected Material Code` is allowed annotate-only with `blocking: false`. Other filters and policy fields fail verification.

The streaming check uses the same scoped Entra credentials as the account binding check. Deployment reads use `2026-05-01`; RAI policy reads use the latest stable `Microsoft.CognitiveServices/accounts/raiPolicies` API version, `2026-11-01`:

- List deployments: `GET https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/{name}/deployments?api-version=2026-05-01`
- Read each distinct referenced RAI policy: `GET https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/{name}/raiPolicies/{raiPolicyName}?api-version=2026-11-01`

For Azure OpenAI, the verifier reads `value[].properties.raiPolicyName` from non-Anthropic-format deployments, then reads the full referenced RAI policy object. Streaming is considered enabled only when the mode is `Asynchronous_filter` or `Deferred`; every policy field and filter row is checked against the allowlist. The same deployment-list read checks the identity of every catalog-named deployment.
The deployment-only poll checks each page before requesting the next, so a known
binding violation cannot be delayed by a later stalled page. Doctor retains the
full audit to collect findings across all readable pages. An empty account passes the binding check. Foundry has no ARM streaming-policy check.

For Azure OpenAI's non-Anthropic-format deployments, asynchronous content filtering (streaming-safe, no completion buffering) is required and enforced as gm policy. A synchronous or buffering policy fails the startup gate and continuous verification. A policy finding is fatal and includes the Azure portal setting or ARM field to change.

### RAI policy allowlist

The verifier accepts the ARM resource envelope fields `etag`, `id`, `name`, `systemData`, `tags`, and `type`, plus `properties`. Within `properties`, it accepts `basePolicyName`, `mode`, `type`, `contentFilters`, and optional `format: ContentFilters`; absent or empty `customBlocklists`, `customTopics`, and `safetyProviders` mean no attached feature. Non-empty custom blocklists, custom topics, or safety-provider arrays fail. The Azure SDK for Java also models the `customTopics` property and describes it as a list of custom RAI topics ([`RaiPolicyProperties`](https://learn.microsoft.com/en-us/java/api/com.azure.resourcemanager.cognitiveservices.models.raipolicyproperties?view=azure-java-stable)). Metadata fields have their documented string/object shapes.

Within `contentFilters`, the four standard harm categories (`Hate`, `Sexual`, `Violence`, `Selfharm`) are allowed with `Prompt` or `Completion` source, a `Low`, `Medium`, or `High` `severityThreshold`, and boolean `enabled` and `blocking` fields. Microsoft's [DefaultV2 settings](https://learn.microsoft.com/en-us/azure/foundry/guardrails/default-safety-policies) list all four categories on prompts and completions at Medium severity. This verifier retains the existing threshold range for custom policies. When `action` is `BLOCKING` or `ANNOTATING`, it must agree with `blocking`.

The following additional rows are allowed only in these shapes:

| Filter | Required shape | Microsoft documentation |
| --- | --- | --- |
| `Jailbreak` | `enabled: true`, `source: Prompt`; `blocking` must be boolean; no severity threshold | Microsoft's default policy lists user prompt attack detection on prompts. The [content-filter guide](https://learn.microsoft.com/en-us/azure/foundry-classic/openai/how-to/content-filters) describes direct-attack detection as a prompt-side filter that can filter or annotate. |
| `Protected Material Text` | `enabled: true`, `blocking: true`, `source: Completion`; no severity threshold | DefaultV2 lists protected text on completions. Microsoft's [configuration example based on `Microsoft.DefaultV2`](https://learn.microsoft.com/en-us/azure/foundry-classic/foundry-models/how-to/configure-content-filters) shows the ARM row and blocking setting; the [content-filter guide](https://learn.microsoft.com/en-us/azure/foundry-classic/openai/how-to/content-filters) describes it as output-side text detection and blocking. |
| `Protected Material Code` | `enabled: true`, `blocking: false`, `source: Completion`; no severity threshold | DefaultV2 lists protected code on completions. Microsoft's `Microsoft.DefaultV2` configuration example shows the ARM row in annotate-only mode, which returns code-source and license annotations without blocking the completion. |

If a content-filter row has `action: NONE` (or `None`), the verifier uses the row's boolean `blocking` field as authoritative. `BLOCKING` still requires `blocking: true`, and `ANNOTATING` still requires `blocking: false`; contradictory pairs and other action values fail. This accepts the returned live shape while preserving the configured blocking value.

These accepted shapes preserve the streaming and capture checks. The policy must still use `Asynchronous_filter` or `Deferred`, so the filter does not select a synchronous buffering mode. Jailbreak remains enabled and prompt-side; allowing its blocking setting changes prompt filtering behavior without adding an output sink. The optional `properties.format` discriminator is accepted only as `ContentFilters`; ACS and unknown values fail. Unknown fields, unknown filter names, synchronous modes, custom safety features, egress policies, diagnostic settings, and other secondary sinks remain rejected.

Indirect-attack/document filtering, PII, Spotlighting, profanity, custom blocklists, additional safety providers, egress policies, unrecognized filter names, and unknown fields are rejected. Microsoft documents the policy resource and these other ARM feature fields in the [stable 2026-11-01 RAI policy schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.cognitiveservices/2026-11-01/accounts/raipolicies); Spotlighting, PII filtering, prompt shields, and blocklists are described in the [guardrails overview](https://learn.microsoft.com/en-us/azure/ai-foundry/guardrails/guardrails-overview) and [content-filter configuration](https://learn.microsoft.com/en-us/azure/ai-services/openai/how-to/content-filters).

The verifier reads each referenced policy with `GET .../raiPolicies/{deployment.properties.raiPolicyName}?api-version=2026-11-01`. A `properties.format` finding refers to that fetched policy response; it is not derived from the deployment's `properties.model.format`. For the live Azure account, `properties.format: ContentFilters` is present in the `2026-11-01` response and also in the `2026-09-15-preview` response; the `2026-05-01` response lacks the field. The fixture records the `2026-11-01` response. Its resource identifiers and creator email addresses have been replaced. The captured content-filter rows return `action: NONE`; the enabled, prompt-side `Jailbreak` row has `blocking: true`.

The representative ARM GET fixtures under `azure-verify/fixtures/` combine Microsoft's [RAI policy GET response and resource metadata schema](https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/rai-policies/get?view=rest-aiservices-accountmanagement-2024-10-01) with the DefaultV2 rows and actions from the linked Microsoft policy documentation. The DefaultV2 reference specifies prompt scope for jailbreak detection but does not specify that row's blocking action; constructed fixtures exercise both blocking and annotate-only behavior. `rai-default-v2-constructed-variant.json` is a constructed synchronous policy variant used to test rejection by mode; it is not a verified stock `Microsoft.DefaultV2` GET response. The asynchronous user-managed policy fixture is also a constructed variant. `rai-live-async-policy.json` is a redacted capture from a live Azure account, taken with `api-version=2026-11-01`; resource identifiers and creator email addresses have been replaced. The rejected egress-policy fixture includes the effective `mode` and `defaultAction` returned by GET; Microsoft's [RAI egress policy schema](https://learn.microsoft.com/en-us/javascript/api/@azure/arm-cognitiveservices/raiegresspolicyconfig?view=azure-node-preview) documents that GET returns those effective values. The remaining fixtures are documentation-based or constructed to isolate accepted and rejected features.

The account's diagnostic-settings list must be empty. Any setting fails the gate, regardless of enabled state, category, or destination; the verifier does not classify individual settings as safe. See the Security boundary section for the operator migration note.

After the startup gate passes, `attestd` re-runs the full Azure owner-capture verification every 240 seconds by default and polls the ARM deployment list for model binding every 60 seconds. The full-sweep override remains `GM_AZURE_VERIFY_INTERVAL_SECS`, with values below 60 seconds clamped to 60 seconds. Transient verification errors such as Azure management/login network errors, timeouts, HTTP 408/429/5xx responses, or response decode failures use bounded exponential backoff with jitter when the response has no valid `Retry-After`. A valid `Retry-After` value in seconds or HTTP-date form is honored and capped at 60 seconds. ARM retry cooldowns are keyed by subscription/resource group/account plus request class (`Binding`, `Capture`, `CaptureDeployment`, `ChangeHistory`, or `StreamingPolicy`); a cooldown in one class does not delay another class for the same account. Entra token cooldowns are keyed by tenant/client, and access tokens are reused until shortly before their reported expiry. The default `GM_AZURE_VERIFY_TRANSIENT_FAILURE_LIMIT=3` is a warning threshold; reaching it does not stop serving. A capture sweep is successful only when every required account and project read, deployment read, referenced RAI-policy read, and Activity Log read completes. `/readyz` becomes unavailable when the last successful capture sweep is older than two sweep intervals plus 60 seconds (540 seconds at the default interval). The capture deadline is anchored to the last success; attempts and partial reads do not extend it. Deployment evidence still expires two deployment intervals (120 seconds) after the **last successful** binding verification, including the boot observation. For example, a 429 at t=60 with `Retry-After: 10` schedules a retry no earlier than t=70 and allows a recovered binding to remain fresh; repeated failures cannot stop the worker before the unchanged t=120 evidence deadline. Without a successful retry, verification stops when that deadline is reached. A definitive verification finding or either staleness deadline stops `attestd` with a non-zero exit so the container restarts and the boot gate blocks serving. Before Envoy starts, the serving verifier refreshes expired boot evidence. Fatal verification bypasses graceful draining so in-flight attestation or DNS work cannot keep Envoy serving.
Envoy validates the Azure OpenAI and Foundry upstreams against the system CA bundle with their configured DNS SAN suffix rules. Bedrock is tighter: its SAN is matched exactly against the constructed `bedrock-mantle.<region>.api.aws` host. Root pinning was dropped because it is out of scope for the operator threat model — a miner operator cannot obtain a valid cert for a Microsoft-owned hostname regardless of the trusted-root set — and a pinned bundle would fail closed if Microsoft rotates its Azure PKI. Direct `api.openai.com` uses the same system CA bundle and exact SAN pin approach.

## Change history

The verifier also checks the account's change history by reading the Azure Activity Log endpoint `GET /subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values` with `api-version=2015-04-01`. Its URL-encoded filter value is `eventTimestamp ge '<start>' and eventTimestamp le '<end>' and resourceGroupName eq '<rg>'`; it selects `authorization,correlationId,eventTimestamp,operationId,operationName,resourceId,status`.

Diagnostic-settings writes and deletes; account writes; account and project connection or capability-host writes and deletes; and Azure OpenAI RAI-policy writes and deletes fail verification. Doctor also lists deployment and project changes, plus Foundry RAI-policy changes. Events are grouped by operation ID, with correlation ID used when no operation ID is present. Any `Failed` event excludes that operation; other statuses, including `Started`, unknown, or missing values, count.

Changes recorded in the last max(60 minutes, freshness window + 30 minutes) fail verification; doctor also lists 90 days. Azure generates Activity Log entries, subscription owners cannot change or delete them, and entries are retained for 90 days ([Activity Log overview](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log), [List Activity Logs REST API](https://learn.microsoft.com/en-us/rest/api/monitor/activity-logs/list)). The service principal needs `Microsoft.Insights/eventtypes/values/read` for the account's resource group. If the Activity Log read returns 403, grant `Reader` (or `Monitoring Reader`) on the resource group.

## Required miner configuration

Azure miners must provide:

- `OPENAI_UPSTREAM=azure`
- `AZURE_OPENAI_ENDPOINT`
- `AZURE_OPENAI_API_KEY`
- `AZURE_TENANT_ID`
- `AZURE_SUBSCRIPTION_ID`
- `AZURE_RESOURCE_GROUP`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`

The Entra app/service principal should have `Reader` scoped to the Azure OpenAI resource so `attestd` can read the account and capture settings. It also needs `Microsoft.Insights/eventtypes/values/read` for the account's resource group; if the Activity Log read returns 403, grant `Reader` (or `Monitoring Reader`) on the resource group.

Azure deployments must use a content-filter RAI policy configured for asynchronous filtering. In ARM, this is the RAI policy `mode`, not a deployment-level `contentFilters` field. The deployment's `properties.raiPolicyName` must point to a policy whose `properties.mode` is `Asynchronous_filter` or `Deferred`, and whose fields pass the allowlist above. The default synchronous modes buffer completions under `stream:true` and are not allowed for gm Azure miners.

## Security boundary

The owner-capture checks bind the Azure account to the configured endpoint by ARM identity, require every catalog-named deployment to serve its exact canonical model in the adapter's format, and reject secondary storage or monitoring sinks (`userOwnedStorage`, `raiMonitorConfig`). For Azure OpenAI, they also require the ARM-reported RAI policy mode to be `Asynchronous_filter` or `Deferred` and the policy to pass the field allowlist for each Azure-governed deployment. This verifies configuration; it does not prove that inference responses are never buffered server-side. These checks run at container startup; the full sweep repeats every 240 seconds by default and deployment binding is polled every minute. `/readyz` requires both binding evidence and a complete capture sweep to be fresh. A policy finding detected after startup terminates `attestd` and restarts the container.

Network operators on the path between the miner CVM and Azure observe only TLS-encrypted ciphertext. Prompt content stays confidential end-to-end through Envoy: the RA-TLS data plane is terminated inside the TEE, and the Azure OpenAI and Foundry upstream connections are validated against the system CA bundle with their configured DNS SAN suffix rules. Bedrock is tighter: its SAN is matched exactly against the constructed `bedrock-mantle.<region>.api.aws` host. The ARM account binding checks verify that the Azure endpoint belongs to the miner's own resource, not a third-party account.

The account must export nothing. The diagnostic-settings list must be **empty** — presence of any setting is the failure, enabled or not, whatever its categories, whatever its destination. This is a property of the account, not of the upstream it serves, so it applies to Azure `OpenAI` and Foundry alike. `AIServices` accounts additionally must have no connections and no capability hosts, on the account and on every project.

Earlier releases only *warned* on unexpected Azure `OpenAI` log categories. That was weaker than this document claimed, and it is now enforced.

**Operator migration.** The gate lives in the miner image, so an already-running miner is unaffected until it deploys a newer image version. A miner that redeploys — including for an unrelated reason, such as adding a provider key — picks up the newest approved image and must pass the complete capture and RAI policy checks. Existing policies that previously passed the mode check can now fail if they contain a disallowed filter or field. Run `gmcli doctor` before upgrading and adjust Azure AI Foundry **Content filters** or the policy's ARM `properties` to the allowlist. A diagnostic setting also fails the boot gate; the failure names the setting and prints the `az monitor diagnostic-settings delete` command to remove it.

## Microsoft Foundry (`ANTHROPIC_UPSTREAM=foundry`)

Claude on Foundry is served over Anthropic's own Messages API
(`https://<resource>.services.ai.azure.com/anthropic/v1/messages`), so the data
plane is a host/path/header rewrite with no body translation. What differs is
verification.

Azure's Responsible-AI content filter is **not** in Claude's inference path on
Foundry ("Foundry doesn't provide built-in content filtering for Claude models at
deployment time"), so the async-filter check that proves non-buffered streaming
for Azure `OpenAI` has no equivalent here and the verifier does not consult
`raiPolicyName` at all. Microsoft's own Claude reference templates *do* set
`raiPolicyName: Microsoft.DefaultV2` on Claude deployments, and it is inert —
reading it would prove nothing in either direction. Streaming for Foundry offers
is therefore established empirically by the registry's inference probe, not
attested from ARM. This is stated plainly rather than dressed up as an
attestation.

The account must be **inference-only**, and the checks are strict rather than
allowlist-based (the same sweep runs for Azure `OpenAI`; the project/connection
checks apply to `AIServices` accounts, which are the only kind that has them):

- account `kind` must be exactly `AIServices`
- `properties.customSubDomainName` binds the ARM account to the configured host
- `properties.raiMonitorConfig` must be null, `properties.userOwnedStorage` empty
- the diagnostic-settings list must be **empty** — on the account and on every
  project. The verifier rejects every setting without interpreting individual
  fields or categories. Microsoft's field-level documentation for the
  `RequestResponse` category is incomplete for this resource kind, so the
  requirement remains an empty list.
- the account's and every project's `connections` must be empty. An `AppInsights`
  connection alone is enough for Foundry to trace **prompt content** server-side
  with no code change by the caller ("Foundry enables it for you automatically
  once you connect an Application Insights resource to your project"). Rejecting
  every connection category — not just `AppInsights` — also fails closed on sink
  categories Azure adds later.
- the account's and every project's `capabilityHosts` must be empty (they
  redirect Agent-Service storage to operator-owned stores).

Foundry's "online evaluation / continuous monitoring" of sampled live traffic is
**not** an independent capture surface: it is downstream of captured data, and
every Microsoft how-to lists a connected Application Insights resource as a
prerequisite. With no connection and an uninstrumented caller, it has nothing to
read. The connection gate above is what neutralizes it.

### What Foundry verification does NOT cover

- **Anthropic-side retention.** Anthropic is an independent data processor on
  Foundry and retains prompts and outputs for 30 days, with exceptions-only Trust
  & Safety review; Foundry ZDR is a separate contractual arrangement. No ARM
  property represents these terms. The `direct` Anthropic backend has the same
  provider-retention posture.
- **Azure governance.** Boot-time and periodic ARM checks report the resource
  configuration observed by each successful sweep; they do not enforce Azure
  policy. Use Azure governance controls, such as a management-group deny
  assignment, when continuous enforcement is required. This applies equally to
  the Azure `OpenAI` backend and is not specific to Foundry.

### Required miner configuration

`ANTHROPIC_UPSTREAM=foundry`, `AZURE_FOUNDRY_ENDPOINT`, `AZURE_FOUNDRY_API_KEY`,
plus a read-only Entra service principal for ARM: `AZURE_FOUNDRY_TENANT_ID`,
`AZURE_FOUNDRY_SUBSCRIPTION_ID`, `AZURE_FOUNDRY_RESOURCE_GROUP`,
`AZURE_FOUNDRY_CLIENT_ID`, `AZURE_FOUNDRY_CLIENT_SECRET`. These are separate from
the `AZURE_*` Azure `OpenAI` variables on purpose: a worker may hold the two
accounts in different tenants, subscriptions, or resource groups.

Name each Foundry deployment exactly the canonical gm model id. The request
body passes unchanged through Envoy. ARM must report format `Anthropic` and a
model name equal to each catalog-named deployment's name. A mismatch blocks
boot or takes the worker offline on the 60-second deployment poll. Other names
are ignored by the binding check; missing deployments are left to registry probes
and the gateway. `gmcli doctor` lists name, format, model and version for the bound
account, flags every catalog-named violation, and sends one 1-token request per
honestly named catalog deployment, printing its echoed `model` against its name.

Deployment creation prerequisites, the creation API version, and the replacement
procedure are documented in [Foundry setup](docs/foundry-setup.md). These operator
actions are separate from the verifier's ARM read API.

The model security checks are the in-TEE ARM binding and the gateway's
per-response model echo comparison. Cloud registration, recovery and declaration
retain the registry capability fence `upstream-model-echo`; deployment retains
the image feature name `upstream-model-hop`. Azure OpenAI chat completions and
Foundry Messages each use one HMAC slot for their single cloud key and return 421
for any other slot id. Azure Responses is still rejected with a typed JSON 400
because its echo is the deployment name; Bedrock inference remains disabled
(421 with a slot header, typed 400 without). The registry/gateway contract is unchanged.

The operator procedure for satisfying these checks — which resource kind to
create, the `az` calls that list and clear the connections, capability hosts and
diagnostic settings on the account and its projects, and the read-only service
principal — is in [`docs/foundry-setup.md`](docs/foundry-setup.md). The step
operators most often miss is the Application Insights connection Azure attaches
to any Foundry resource created through the portal: it is the connection this
gate rejects, and it is present by default.

### Provenance of the ARM shapes

The ARM request/response shapes here were built from
`Azure/azure-rest-api-specs` (stable `2026-05-01`) and Microsoft's own
`Azure-Samples/claude` templates. The design deliberately depends on no fact
those sources leave unsettled: every check is either a spec-confirmed field read
or an emptiness assertion.

Since then the connection sweep has been exercised against a live Foundry
account. A portal-created resource carried an `AppInsights` connection nobody
asked for; the account failed verification while it existed and passed once it
was deleted. The Anthropic-native passthrough
(`/anthropic/v1/messages`, `x-api-key` + `anthropic-version: 2023-06-01`) was
confirmed on the same resource, streaming included, and routing was confirmed to
be on the deployment name rather than the canonical model id.
