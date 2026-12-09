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
      "Sid": "VerifyOrganization",
      "Effect": "Allow",
      "Action": "organizations:DescribeEffectivePolicy",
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
| C4 | Every trusted-access program is `requestable`, `eligible`, `disabled`, or `revoked`; `enabled` and unknown states fail. | `aws bedrock put-trusted-access-program-account-enrollment --program-identifier <id> --opt-in disabled --region <region>` |
| C5 | Read only the default project at `/projects/default`. Its response must identify `id: default`; its `dataRetention` is absent, `inherit`, or `none`. Requests do not select another project. | Keep account data-retention at `none`; `gmcli doctor` reports any project response that does not identify `default`. |
| C6 | `guardrailsConfig` is empty. | `aws bedrock delete-enforced-guardrail-configuration --config-id <id> --region <region>` |
| C7 | No effective `BEDROCK_POLICY` applies. `EffectivePolicyNotFoundException` and `AWSOrganizationsNotInUseException` mean absent only on HTTP 400 when named by the header, or by a JSON body type if the header is missing; the body must be a decodable JSON object and any body type must agree with the header. Access denied remains a finding. | Grant `organizations:DescribeEffectivePolicy` to the verification IAM user, or ask the Organizations administrator to remove the effective Bedrock policy. |
| C8 | The bound inference profile is `global.amazon.ergo-1.0`, `SYSTEM_DEFINED`, and `ACTIVE`. | Use an active catalog-bound inference profile. |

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
- [Bedrock inference profiles](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetInferenceProfile.html)
- [Bedrock Chat Completions](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html)
