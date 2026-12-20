# Bedrock verifier operator requirements

The measured Runtime adapter signs verification and inference requests with
the same IAM credentials. Set both `BEDROCK_RUNTIME_ACCESS_KEY_ID` and
`BEDROCK_RUNTIME_SECRET_ACCESS_KEY` as described in the [Runtime setup guide](docs/bedrock-runtime-setup.md).
Select `--anthropic-upstream bedrock` to serve Claude Messages.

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
      "Effect": "Allow",
      "Action": "organizations:DescribeEffectivePolicy",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "cloudtrail:LookupEvents",
      "Resource": "*"
    }
  ]
}
```

If you scope the two inference actions, include the inference profile and
its foundation model in the serving region. Also include the following
resources for each binding.

- For [geographic profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html),
  include the foundation model in every destination region.
- For [global profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html),
  include the global foundation model ARN with empty region and account fields.

## Regional admission

The adapter and `gmcli doctor` read `GET /model-bindings/bedrock/v2` from the
selected network's registry over HTTPS. Every region in a Runtime binding's
`verify_regions`, including its serving region, must have current verification
for the selected profile. The profile must be `ACTIVE` and `SYSTEM_DEFINED`
in each of those regions, with a nonempty list of valid regional model ARNs.
From the serving region, every model ARN region for that profile must be in
the row's `verify_regions`.
The regional account mode must belong to every applicable
row's `retention_modes`. The registry can specify `none`, `default` and
`aws_review`. Fable 5.x requires a binding with only `aws_review`.

Changed regional inputs close admission for the affected region until fresh
verification succeeds. The adapter retries while the region is closed and
returns HTTP 503 for requests that need that region. Only an accepted registry
snapshot refreshes binding freshness; a rejected snapshot leaves its timestamp
unchanged, and the snapshot expires at its normal maximum age. Account
verification expires independently. A definitive failure for an admitted
region under unchanged inputs stops the worker.

The first full CloudTrail history check after process start uses the same
89-day lookback as `gmcli doctor`. Later checks resume from the last successful
check with the verifier's normal overlap. Required regional CloudTrail
lookups must complete and regional history must pass. Organizations history
in `us-east-1` is informational in `gmcli doctor`.

## Inference

Run `gmcli doctor` after configuring the account. It can send a billable,
non-streaming request with a one-token output limit for each eligible Runtime
binding. It compares the returned model with the row's `response_model`.

Runtime uses SigV4 with the binding's region and API format.

| API | Endpoint |
| --- | --- |
| Chat Completions | `https://bedrock-runtime.{region}.amazonaws.com/openai/v1/chat/completions` |
| Messages | `https://bedrock-runtime.{region}.amazonaws.com/anthropic/v1/messages` |

Successful responses require input and output token counts. For streaming
Chat Completions the adapter sets `stream_options.include_usage` to `true`.
Both APIs require valid usage before the adapter releases the terminal event.
