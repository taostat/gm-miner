# Bedrock verifier operator requirements

The verifier uses the AWS API request shapes below. AWS documentation confirms
those API contracts; operators must still configure the required account
settings and IAM actions before running `gmcli doctor`.

## Credential and least-privilege policy

Use one dedicated IAM user access key for Bedrock inference and verification.
`sts:GetCallerIdentity` needs no permission. Attach only the serving and
verification actions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Serve",
      "Effect": "Allow",
      "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
      "Resource": "*"
    },
    {
      "Sid": "VerifyBedrock",
      "Effect": "Allow",
      "Action": [
        "bedrock:GetModelInvocationLoggingConfiguration",
        "bedrock:GetAccountDataRetention",
        "bedrock:GetAccountDataRetentionStorage",
        "bedrock:ListTrustedAccessPrograms",
        "bedrock:ListProjects",
        "bedrock:GetProject",
        "bedrock:ListEnforcedGuardrailsConfiguration",
        "bedrock:GetInferenceProfile"
      ],
      "Resource": "*"
    },
    {
      "Sid": "VerifyEffectivePolicy",
      "Effect": "Allow",
      "Action": "organizations:DescribeEffectivePolicy",
      "Resource": "*"
    },
    {
      "Sid": "VerifyCloudTrail",
      "Effect": "Allow",
      "Action": "cloudtrail:LookupEvents",
      "Resource": "*"
    }
  ]
}
```

`Resource: "*"` on inference actions lets a new registry binding work without
an IAM policy edit. An operator who scopes these resources must update the
policy when adding a binding.

## Account settings checked by doctor

Each region's allowed account retention modes are the intersection of `retention_modes` for every Runtime binding whose `verify_regions` includes that region.

| Check | Operator requirement | Doctor fix |
| --- | --- | --- |
| C0 | STS `GetCallerIdentity` must return the intended 12-digit account ID and a valid principal ARN. | Use the access key for the intended AWS account. |
| C1 | Model invocation logging has no S3 or CloudWatch destination. | `aws bedrock delete-model-invocation-logging-configuration --region <region>` |
| C2 | Account data-retention mode is in the region's shared Runtime binding modes. | Use one of the allowed `retention_modes` shown by verification. |
| C3 | Storage configuration is absent only on HTTP 404 when the header names `ResourceNotFoundException` (or, if missing, a JSON body type names it); the body must be a decodable JSON object, and any body type must agree with the header. | `aws bedrock delete-account-data-retention-storage --model-provider <anthropic\|openai> --region <region>` |
| C4 | The current check reads `programSummaries[].status` from `ListTrustedAccessPrograms` in the verified Bedrock region. `requestable`, `eligible`, `disabled`, or `revoked` pass; `enabled` and unknown states fail. | Disable enrollment at the scope that enabled it, or ask the Organizations administrator to disable organization enrollment. |
| C5 | Read only the default project at `/projects/default`. Its response must identify `id: default`; its `dataRetention` is absent, `inherit`, or an allowed region mode. Requests do not select another project. | Keep account data-retention within the allowed region modes; `gmcli doctor` reports any project response that does not identify `default`. |
| C6 | `guardrailsConfig` is empty. | `aws bedrock delete-enforced-guardrail-configuration --config-id <id> --region <region>` |
| C7 | No effective `BEDROCK_POLICY` applies. `EffectivePolicyNotFoundException` and `AWSOrganizationsNotInUseException` mean absent only on HTTP 400 when named by the header, or by a JSON body type if the header is missing; the body must be a decodable JSON object and any body type must agree with the header. Access denied remains a finding. | Grant `organizations:DescribeEffectivePolicy` to the verification IAM user, or ask the Organizations administrator to remove the effective Bedrock policy. |
| C8 | Every inference profile selected by the Runtime bindings for the region is `SYSTEM_DEFINED` and `ACTIVE`. | Use active catalog-bound inference profiles. |

`gmcli doctor` reads schema v2 bindings from the fixed registry origin for the
selected `mainnet` or `testnet` network over verified HTTPS. It audits every
`verify_regions` entry and supplies the same per-region intersection of
`retention_modes` used by the adapter. If the registry cannot be read or the
intersection is empty, doctor reports that condition and does not infer a
region or retention mode.

## CloudTrail change history

`gmcli doctor` reports the event timestamp, region, event name, and caller
identity ARN for retained CloudTrail history. Request parameters are not
printed. History is read in the verified regions for C1, C2, C3, C5, and C6.
`PutOrganizationDataRetentionStorage` is regional and is reported in the region
where it was recorded. Trusted-access enrollment is gated by C4's current-state
check, which reads `ListTrustedAccessPrograms` in each verified Bedrock region.
Organizations history is informational and is read in `us-east-1` for doctor.
The C7 current effective-policy check remains the gate. AWS documents that
omitting `projectIdentifier` resolves participation for the calling account,
including participation inherited from its current organization
([ListTrustedAccessPrograms](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html)).

Doctor requests 89 days of CloudTrail history, using the 90-day event-history
retention with a one-day safety margin. `verify_since` applies its supported-
anchor check against the same doctor lookback. It queries the six finding-
producing regional event names in its supplied region. It does not query C7
Organizations history.

The doctor lookup count includes `LookupEvents` requests only. Let `V` be the
number of verified Bedrock regions. A one-page, no-retry doctor audit makes
`9V + 8` requests: nine regional Bedrock event names in each verified region
and eight Organizations event names in `us-east-1`. A one-page, no-retry
`verify_since` poll makes six regional requests. Pagination and throttling
retries increase the count. Each event-name query stops after 20 pages. The
256-request budget and 30-second deadline apply to the whole history call,
including all regions, pacing, retries, and informational queries. The stated
request counts describe a completed one-page, no-retry call. Budget exhaustion
is reported as incomplete and preserves findings already collected.

| Check | CloudTrail event source and event name | Doctor treatment |
| --- | --- | --- |
| C0 | No change-history event; STS identity is checked directly. | — |
| C1 | `bedrock.amazonaws.com`: `PutModelInvocationLoggingConfiguration`, `DeleteModelInvocationLoggingConfiguration` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutModelInvocationLoggingConfiguration.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteModelInvocationLoggingConfiguration.html)) | A write with an S3 or CloudWatch destination is a finding; deletion or a write without a destination is informational. |
| C2 | `bedrock.amazonaws.com`: `PutAccountDataRetention` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutAccountDataRetention.html)) | A mode outside the region's shared Runtime binding modes is a finding; an allowed mode is informational. |
| C3 | `bedrock.amazonaws.com`: `PutAccountDataRetentionStorage`, `DeleteAccountDataRetentionStorage`, `PutOrganizationDataRetentionStorage` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutAccountDataRetentionStorage.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteAccountDataRetentionStorage.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutOrganizationDataRetentionStorage.html)) | Each write is a finding only in the region where it was recorded; account-storage deletion is informational. |
| C4 | No CloudTrail history lookup. Current status is read with `bedrock:ListTrustedAccessPrograms`. | Trusted-access enrollment is gated by the C4 current-state check in each verified Bedrock region. |
| C5 | `bedrock.amazonaws.com`: `UpdateProject` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_UpdateProject.html)) | A default-project retention mode outside `inherit` or the region's shared Runtime binding modes is a finding; other projects are ignored. |
| C6 | `bedrock.amazonaws.com`: `PutEnforcedGuardrailConfiguration`, `DeleteEnforcedGuardrailConfiguration` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutEnforcedGuardrailConfiguration.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteEnforcedGuardrailConfiguration.html)) | A `Put` is a finding; deletion is informational. |
| C7 | `organizations.amazonaws.com`: `CreatePolicy`, `UpdatePolicy`, `AttachPolicy`, `DetachPolicy`, `DeletePolicy` ([AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreatePolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_UpdatePolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DeletePolicy.html)); `MoveAccount` ([AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_MoveAccount.html)); `EnablePolicyType`, `DisablePolicyType` ([AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_EnablePolicyType.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DisablePolicyType.html)) | Informational only. The caller's results are not a complete Organizations record; the current effective-policy check remains the C7 gate. |
| C8 | No account-level write changes a `SYSTEM_DEFINED` inference profile. | — |

Grant `cloudtrail:LookupEvents` to the verification IAM user. Doctor queries the
nine C1, C2, C3, C5, and C6 event names in each verified Bedrock region, and the
eight C7 Organizations names in `us-east-1`. Organizations history is
informational; a denied or unavailable lookup appears as an information line.
The C7 `DescribeEffectivePolicy` current-state check remains the gate.

Example doctor history output for one verified Bedrock region:

```text
  [ok] Bedrock change history us-east-2
      checks regional capture-setting history; no capture-setting changes found
  [--] Bedrock C7 Organizations history
      C7 Organizations history is informational and is not a complete record; current effective-policy status is checked separately.
  [--] Bedrock CloudTrail history range
      CloudTrail history range requested: <start> through <end> Unix seconds UTC
  [--] Bedrock CloudTrail lookups
      17 LookupEvents requests in this audit
```

`gmcli doctor` exits nonzero if any `[!!]` check is present; `[--]`
informational checks do not change the exit status. C7 history does not change
the `verify_since` result.

Callers must not run audits for the same AWS account concurrently because each
audit owns its own CloudTrail request pacer.

The API references in the table document each operation used as a CloudTrail
event name. The raw CloudTrail request parameters for the organization-level
retention-storage operation have not been validated against a live event. The
CloudTrail name `DeleteOrganizationDataRetentionStorage` and any
organization-level retention-storage delete operation remain UNVERIFIED and are
not queried.

## In-image checks

When `BEDROCK_RUNTIME_ACCESS_KEY_ID` and `BEDROCK_RUNTIME_SECRET_ACCESS_KEY` are
set, the miner image runs `gm-bedrock-runtime-proxy` on `127.0.0.1:8086`. The
image advertises the `bedrock-runtime-bindings-v1` feature, and the registry
admits `amazon` routes only for workers whose approved image carries it.
`gmcli check-streaming` reports Amazon Runtime worker health and gateway traffic
from registry data, using the same health view as other providers.

For each region named by a registry binding, the adapter runs the account
checks above before serving that region and answers HTTP 503 for it until they
pass. The checks run on a fast schedule (every 15 seconds) and a full schedule
(every 240 seconds); a region is admitted once both have passed, and serves
only while both results are fresh.

- A check that cannot complete (a timeout, throttling, or an AWS server error)
  closes its region as soon as that call fails, including a call inside a check
  that makes several, or a CloudTrail lookup, before the rest of the sweep
  returns. A throttled CloudTrail lookup closes the region before it is retried,
  even when the retry succeeds. The region answers 503 until the fast check and the full sweep each
  pass a run started after the error; a full sweep alone does not reopen it.
  The full sweep reruns immediately rather than waiting for its schedule.
  Evidence that expires because checks keep failing to complete has the same
  effect. Other regions and routes keep serving, and the container keeps
  running.
- A permission error on any check call (HTTP 401 or 403, or an AWS code such as
  `AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation` or
  `UnrecognizedClientException`, in the `x-amzn-ErrorType` header or the body,
  under any status) is a failed check, not a retryable one. This holds when the
  response body cannot be read, and a CloudTrail response that names a denial
  is not retried as throttling. The verification credential needs every action in the policy
  above for the region to serve.
- A definitive finding before a region's first admission keeps that region
  closed and schedules another attempt after
  `change_history_window() + VERIFY_OVERLAP`. The schedule is logged. Bedrock Mantle and every other
  route keep serving while the attempt is pending.
- After admission, a failed check stops the adapter, and `start.sh` stops the
  container with it.
- A bindings snapshot that gives any verification region an empty retention
  intersection is rejected before publication. The last accepted snapshot
  remains active, `/healthz` returns 503 until a valid snapshot is accepted,
  and the adapter stays running. If no snapshot has been accepted, inference
  requests for those bindings return 503.

## Doctor inference probe

Run `gmcli doctor` after configuring the access key and account settings. For
each Runtime binding, the probe sends one non-streaming, one-token Chat
Completions request to
`https://bedrock-runtime.{region}.amazonaws.com/openai/v1/chat/completions`
with the binding's `upstream_model`. Doctor checks that the response model
matches the binding's `response_model`.

For inference responses, a unary HTTP 200 is released only when the JSON has a
valid `usage` object with prompt and completion token counts. Missing or invalid
usage produces the adapter's fixed HTTP 502 response.

## AWS API references

- [STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
- [Bedrock invocation logging](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetModelInvocationLoggingConfiguration.html)
- [Bedrock account data retention](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetAccountDataRetention.html)
- [Bedrock retention storage](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetAccountDataRetentionStorage.html)
- [Bedrock trusted-access programs](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html)
- [Bedrock projects](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListProjects.html)
- [Bedrock enforced guardrails](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListEnforcedGuardrailsConfiguration.html)
- [Organizations DescribeEffectivePolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeEffectivePolicy.html)
- [CloudTrail LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html)
- [Bedrock inference profiles](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetInferenceProfile.html)
- [Bedrock Chat Completions](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html)
