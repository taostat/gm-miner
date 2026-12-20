# Serving Claude through AWS Bedrock Runtime

A checklist for a new miner serving Claude from Bedrock Runtime. The account checks are
described in [`BEDROCK_VERIFY_NOTES.md`](../BEDROCK_VERIFY_NOTES.md).

Use `gmcli` and the miner image from the same release, with the
`bedrock-runtime-bindings-v1` image feature.

## 1. Read the network's Runtime bindings

The registry's binding snapshot is the source of truth for which models, inference profiles,
regions and retention modes a Runtime miner serves. Read it before setting up the account:

```sh
registry=https://registry.saygm.com        # testnet: https://test-registry.saygm.com
curl -fsS "$registry/model-bindings/bedrock/v2" |
  jq -r '.bindings[] | select(.endpoint == "runtime")
    | [.provider, .model, .upstream_model, .region,
       (.verify_regions | join(",")), (.retention_modes | join(","))] | @tsv'
```

The columns are provider, model, inference profile, serving region, verification regions and
allowed retention modes. For example, a Fable 5.2 row with a `us.` inference profile could list
`us-east-1`, `us-east-2` and `us-west-2` as verification regions.

## 2. Create the IAM user and policy

In the AWS account that will serve, create a dedicated IAM user and attach this policy:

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

Create an access key pair for the user. To scope the inference resources instead of `"*"`, see
the [least-privilege policy](../BEDROCK_VERIFY_NOTES.md#credential-and-least-privilege-policy).

## 3. Enable model access in every verification region

In the Bedrock console, enable access to each Claude model you will serve, in **every** region
listed in its row's verification regions.
Complete any subscription or first-use form AWS asks for.

## 4. Set the account data retention mode

Account data retention is set per region, for the whole account. In each verification region,
set a mode that is allowed by **every** Runtime row listing that region. In the Fable 5.2 example,
all three regions require `aws_review`. The mode also applies to any other
Bedrock traffic of the account in that region.

With a current AWS CLI and an identity allowed `bedrock:PutAccountDataRetention` (the miner's IAM user
does not need it):

```sh
for region in us-east-1 us-east-2 us-west-2; do
  aws bedrock put-account-data-retention --mode aws_review --region "$region" --no-cli-pager
  aws bedrock get-account-data-retention --region "$region" --query mode --output text
done
```

## 5. Check the account settings

In each verification region the account must have:

- model invocation logging with no S3 or CloudWatch destination;
- no account data retention storage configured;
- every trusted access program `requestable`, `eligible`, `disabled` or `revoked`;
- no enforced guardrail configuration;
- a default Bedrock project whose retention is unset, `inherit` or an allowed mode;
- CloudTrail event history readable by the miner's IAM user (`cloudtrail:LookupEvents`).

The account must have no effective AWS Organizations `BEDROCK_POLICY`.

In each verification region, the last 89 days must be free of account changes that violate
the Bedrock Runtime requirements. `gmcli doctor` shows when the wait ends for each affected region.

## 6. Set the keys

```sh
gmcli set-api-keys --anthropic-upstream bedrock \
  --bedrock-runtime-access-key-id <access-key-id> \
  --bedrock-runtime-secret-access-key <secret-access-key>
```

## 7. Run `gmcli doctor`, then deploy

`gmcli doctor` checks the account in every verification region and sends one billable
request with a one-token output limit for each eligible Runtime binding. Fix every `[!!]` line
and rerun until it passes; each Claude model you will offer must show
`[ok] Bedrock binding anthropic/<model>`.

Then [deploy](../README.md#4-deploy-your-miner) and
[declare your products](../README.md#5-declare-your-products-and-prices).

Claude Sonnet 4.6 is not served on Bedrock Runtime in this release.
