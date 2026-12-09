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
      "Sid": "VerifyRegions",
      "Effect": "Allow",
      "Action": ["account:ListRegions"],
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

| Check | Operator requirement | Doctor fix |
| --- | --- | --- |
| C0 | STS `GetCallerIdentity` must return the intended 12-digit account ID and a valid principal ARN. | Use the access key for the intended AWS account. |
| C1 | Model invocation logging has no S3 or CloudWatch destination. | `aws bedrock delete-model-invocation-logging-configuration --region <region>` |
| C2 | Account data-retention mode is exactly `none`. | `aws bedrock put-account-data-retention --mode none --region <region>` |
| C3 | Storage configuration is absent only on HTTP 404 when the header names `ResourceNotFoundException` (or, if missing, a JSON body type names it); the body must be a decodable JSON object, and any body type must agree with the header. | `aws bedrock delete-account-data-retention-storage --model-provider <anthropic\|openai> --region <region>` |
| C4 | The current check reads `programSummaries[].status` from `ListTrustedAccessPrograms` in the verified Bedrock region. `requestable`, `eligible`, `disabled`, or `revoked` pass; `enabled` and unknown states fail. | Disable enrollment at the scope that enabled it, or ask the Organizations administrator to disable organization enrollment. |
| C5 | Read only the default project at `/projects/default`. Its response must identify `id: default`; its `dataRetention` is absent, `inherit`, or `none`. Requests do not select another project. | Keep account data-retention at `none`; `gmcli doctor` reports any project response that does not identify `default`. |
| C6 | `guardrailsConfig` is empty. | `aws bedrock delete-enforced-guardrail-configuration --config-id <id> --region <region>` |
| C7 | No effective `BEDROCK_POLICY` applies. `EffectivePolicyNotFoundException` and `AWSOrganizationsNotInUseException` mean absent only on HTTP 400 when named by the header, or by a JSON body type if the header is missing; the body must be a decodable JSON object and any body type must agree with the header. Access denied remains a finding. | Grant `organizations:DescribeEffectivePolicy` to the verification IAM user, or ask the Organizations administrator to remove the effective Bedrock policy. |
| C8 | The bound inference profile is `global.amazon.ergo-1.0`, `SYSTEM_DEFINED`, and `ACTIVE`. | Use an active catalog-bound inference profile. |

## CloudTrail change history

`gmcli doctor` checks retained CloudTrail history for capture-setting changes.
It reports the event timestamp, region, event name, and caller identity ARN.
Capture-enabling C1–C6 writes are findings; recognized delete and disable events
are informational. Request parameters are not printed. The verifier queries
each closed-table event name separately. It reads regional settings only in the
verified Bedrock regions. `PutOrganizationDataRetentionStorage` is regional and
is reported only for the region where it was written. Account enrollment history
is queried in every enabled region returned by Account Management `ListRegions`;
disabled and in-progress regions are not queried for Bedrock events. Organization
enrollment history is also queried for doctor, but is informational only. The
current C4 check remains the gate and reads `ListTrustedAccessPrograms` status.
AWS documents that omitting `projectIdentifier` resolves participation for the
calling account, including participation inherited from its current
organization ([ListTrustedAccessPrograms](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html)).

Region discovery uses Account Management `ListRegions` as the single source of
region names and `RegionOptStatus`; grant `account:ListRegions` to the
verification IAM user. Region status and lifecycle history are reviewed as part
of CloudTrail coverage. If coverage cannot be confirmed, doctor reports a
failure and `verify_since` returns a transient result. Enabled regions continue
through the Bedrock history checks. Doctor reports the requested history range.

AWS documents `EnableRegion` and `DisableRegion` as Account Management API
operations and says Region enable/disable requests are logged to CloudTrail in
the target account. Account Management is a global service hosted in
`us-east-1`; its CloudTrail examples use `eventSource: account.amazonaws.com`
and `awsRegion: us-east-1`. CloudTrail's `eventName` is the requested API
action, so the verifier looks up the two operation names separately. The
related `Region Opt-In Status Change` notification is a separate best-effort
EventBridge event (`source: aws.account`, event `region: us-east-1`); it is not
used as the CloudTrail record.

The lookup count is printed for each doctor audit. Let `V` be verified Bedrock
regions, `E` the number of account regions whose status is `ENABLED` or
`ENABLED_BY_DEFAULT`, and `I` be 1 when the account has any opt-in region (0
otherwise). A one-page, no-retry doctor audit makes `9V + 2E + 2I + 8`
`LookupEvents` requests: nine regional names, two Bedrock account-wide names
per enabled region, two Account Management lifecycle names in `us-east-1`, and
eight Organizations names. A `verify_since` poll makes `E + 2I` account-wide
and lifecycle lookups, plus six regional lookups when its target region is
enabled (deletion-only names are not queried); it does not query C7 or organization-enrollment history. `ListRegions`
is a separate AWS request and is not included in the printed lookup count, but
it and the two lifecycle lookups count against the shared 256-request budget.
Pagination and retries increase the count. Each event-name query stops after
20 pages or the 30-second deadline; budget exhaustion is reported as incomplete
and preserves findings already collected.

| Check | CloudTrail event source and event name | Doctor treatment |
| --- | --- | --- |
| C0 | No change-history event; STS identity is checked directly. | — |
| C1 | `bedrock.amazonaws.com`: `PutModelInvocationLoggingConfiguration`, `DeleteModelInvocationLoggingConfiguration` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutModelInvocationLoggingConfiguration.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteModelInvocationLoggingConfiguration.html)) | A write with an S3 or CloudWatch destination is a finding; deletion or a write without a destination is informational. |
| C2 | `bedrock.amazonaws.com`: `PutAccountDataRetention` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutAccountDataRetention.html)) | A mode other than `none` is a finding; `none` is informational. |
| C3 | `bedrock.amazonaws.com`: `PutAccountDataRetentionStorage`, `DeleteAccountDataRetentionStorage`, `PutOrganizationDataRetentionStorage` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutAccountDataRetentionStorage.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteAccountDataRetentionStorage.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutOrganizationDataRetentionStorage.html)) | Each write is a finding only in the region where it was recorded; account-storage deletion is informational. |
| C4 | `bedrock.amazonaws.com`: `PutTrustedAccessProgramAccountEnrollment`, `PutTrustedAccessProgramOrganizationEnrollment` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutTrustedAccessProgramAccountEnrollment.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutTrustedAccessProgramOrganizationEnrollment.html)) | Account enrollment changes can be findings; organization enrollment history is informational only. Current status from `ListTrustedAccessPrograms` is the C4 gate. |
| C5 | `bedrock.amazonaws.com`: `UpdateProject` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_UpdateProject.html)) | A default-project retention mode outside `inherit` or `none` is a finding; other projects are ignored. |
| C6 | `bedrock.amazonaws.com`: `PutEnforcedGuardrailConfiguration`, `DeleteEnforcedGuardrailConfiguration` ([AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutEnforcedGuardrailConfiguration.html), [AWS API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteEnforcedGuardrailConfiguration.html)) | A `Put` is a finding; deletion is informational. |
| C7 | `organizations.amazonaws.com`: `CreatePolicy`, `UpdatePolicy`, `AttachPolicy`, `DetachPolicy`, `DeletePolicy` ([AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreatePolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_UpdatePolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DeletePolicy.html)); `MoveAccount` ([AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_MoveAccount.html)); `EnablePolicyType`, `DisablePolicyType` ([AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_EnablePolicyType.html), [AWS Organizations API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DisablePolicyType.html)) | Informational only. The caller's results are not a complete Organizations record; the current effective-policy check remains the C7 gate. |
| C8 | No account-level write changes a `SYSTEM_DEFINED` inference profile. | — |
| Region coverage | `account.amazonaws.com`: `EnableRegion`, `DisableRegion`, looked up in `us-east-1` ([Account Management CloudTrail logging](https://docs.aws.amazon.com/accounts/latest/reference/monitoring-cloudtrail.html), [Account Management API operations](https://docs.aws.amazon.com/accounts/latest/APIReference/API_Operations.html), [CloudTrail event fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [Account Management global endpoint](https://docs.aws.amazon.com/accounts/latest/reference/security-privatelink.html)) | Region status and lifecycle history are reviewed; unresolved coverage is reported. |

Grant `cloudtrail:LookupEvents` and `account:ListRegions` to the verification IAM
user. Doctor queries each regional event name in each verified Bedrock region,
account-wide Bedrock names in each enabled region from `ListRegions`, the two
region lifecycle names in `us-east-1`, and Organizations names in `us-east-1`.
Organizations history and organization-enrollment history are informational
only because one caller cannot establish a complete record. A denied or
unavailable Organizations lookup appears as an information line; the C7
`DescribeEffectivePolicy` current-state check remains the gate.

History findings describe events that remain in CloudTrail history. Deleting or
disabling a current setting cannot remove an earlier event; confirm the current
state in the Bedrock runtime checks. A C1–C6 history finding remains a `[!!]`
doctor failure while present in the checked history. It does not prevent the
inference probe when current-state checks pass. `gmcli doctor` exits nonzero if
any `[!!]` check is present; `[--]` informational checks do not change the exit
status. C7 history never reports complete coverage and never changes the
`verify_since` result.

Callers must not run audits for the same AWS account concurrently because each
audit owns its own CloudTrail request pacer.

The API references in the table document each operation used as a CloudTrail
event name. The raw CloudTrail request parameters for the organization-level
storage and enrollment operations have not been validated against a live event.
The CloudTrail name `DeleteOrganizationDataRetentionStorage` and any
organization-level retention-storage delete operation remain UNVERIFIED and
are not queried.

## Doctor inference probe

Run `gmcli doctor` after configuring the access key and account settings. The
probe sends one non-streaming, one-token Chat Completions request to
`https://bedrock-runtime.{region}.amazonaws.com/openai/v1/chat/completions`
with model `global.amazon.ergo-1.0`. Doctor checks that the response model
matches that exact profile identifier.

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
- [Account Management ListRegions](https://docs.aws.amazon.com/accounts/latest/APIReference/API_ListRegions.html)
- [Logging Account Management API calls with CloudTrail](https://docs.aws.amazon.com/accounts/latest/reference/monitoring-cloudtrail.html)
- [Monitoring Account Management events with EventBridge](https://docs.aws.amazon.com/accounts/latest/reference/monitoring-eventbridge.html)
- [CloudTrail event record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [AWS account region lifecycle](https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html)
- [Bedrock inference profiles](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetInferenceProfile.html)
- [Bedrock Chat Completions](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html)
