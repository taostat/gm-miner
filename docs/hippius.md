# Hippius miner development preview

Only an explicit development build includes these commands. Default builds,
release binaries and the Phala miner image exclude them, even if a release
build selects all Cargo features. Use a separate config directory for this
preview. The [synthetic testnet image](#build-the-testnet-only-image) has a
dedicated entry point and no operator commands.

Use this development build of `gmcli` to prepare a worker locally and check
Hippius App Engine access. Phala remains the default. Choose `--cloud hippius`
on each command that creates a plan or checks access. The network selection
persists across commands.

**Regular worker launch, registration and real provider credentials remain
disabled.** Only the explicit [operator canary](#operator-canary) can create
and remove a billable testnet VM. Keep buyer traffic out of the pilot.

## Try it offline

From the repository root, run the following in a subshell. It uses an isolated
config and a synthetic digest. No account, wallet, registry login, Docker build
or working image is needed.

```sh
cargo build --locked -p gmcli --features hippius-preview
(
  set -eu
  export GMCLI_CONFIG_DIR="$(mktemp -d)"
  echo "Preview files in $GMCLI_CONFIG_DIR"
  image="ghcr.io/taostat/gm-miner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  target/debug/gmcli --network testnet deploy --cloud hippius \
    --app-name miner-hip-01 --region FR --prepare-only \
    --image-ref "$image" --secret-name OPENAI_API_KEY \
    --dist-dir "$GMCLI_CONFIG_DIR/first"
  target/debug/gmcli worker list --local
  target/debug/gmcli worker resume miner-hip-01 --dist-dir "$GMCLI_CONFIG_DIR/retry"
  cmp "$GMCLI_CONFIG_DIR/first/hippius-compose.yaml" \
      "$GMCLI_CONFIG_DIR/retry/hippius-compose.yaml"
)
```

With a Phala primary, use `worker add` in place of `deploy` and give the
worker its own name. Each plan requires a pinned `ghcr.io/taostat/gm-miner`
image reference and at least one direct provider key **name**. Repeat
`--secret-name` for additional providers. The CLI generates the node secret.
Azure, Foundry and Bedrock selectors are outside this preview.

The CLI saves an Ed25519 owner key and node secret per worker in
`$GMCLI_CONFIG_DIR/config.json` (preview default `~/.gmcli-hippius-preview/config.json`, mode 0600).
Keep this file private, including the temporary copy above. Do not share this directory with
standard or older builds. They can drop `hippius_workers` and
`archived_phala_workers` when saving. The optional export contains only public inputs.
If export fails, use `worker resume` with a fresh directory to reproduce the
same bytes and keys. The CLI refuses to overwrite an existing export.

## Rehearse launch, reboot recovery and cleanup offline

Run the [synthetic pilot](../scripts/hippius-rehearsal.py) from the repository root.
It starts a new process per step in a disposable private directory with an
isolated config and no cloud CLI on PATH. It checks that the worker config
is byte-for-byte unchanged after the rehearsal.

```sh
cargo build --locked -p gmcli --features hippius-preview
python3 scripts/hippius-rehearsal.py
```

The example models the HTTP/1.1 pilot. It skips wall-clock delays. The
account, project, complete listing, verifier verdict and push result are
synthetic. The app detail, runtime, VM and IPv4 records model the fields
consumed from the CLI. These are local assertions about what a verifier
and stream probe would report. They cannot establish real ownership, guest
integrity, HTTP/2 support, billing status or authority to send keys or delete.
Never put real responses, tokens or secrets in a fixture.

To drive the same sequence manually, use an unlinked prepared plan and
`gmcli worker rehearse NAME --account lab --project pilot`. The first run
saves intent before simulating a lost create response. Subsequent runs with
no snapshot show progress. An explicit network applies only to this command.
The private journal is `$GMCLI_CONFIG_DIR/rehearsal-NETWORK-NAME.json`.
Keep it through restarts. To reset this simulation, discard only that file.

Pass one observation at a time with `--snapshot PATH`. Use the example's
`observe` function for the envelope and event fields. Each successful check
rotates the challenge. A snapshot must echo it and be at most 60 seconds old,
no earlier than the checkpoint and never in the future.

1. Recover a unique VM by exact account, project, name, region, owner and
   Compose bytes. Empty or ambiguous listings leave creation uncertain.
   Never repeat creation. Recheck that identity before each subsequent
   guest operation and before cleanup.
2. Runtime, provisioning and stream observations need fresh `allocation.vm`
   and `allocation.ip` records for the same applied IPv4. An assignment
   still pending or applied after the snapshot's `observed_at` second
   leaves the checkpoint intact. Only `awaiting-secrets` permits
   a verification attempt. A runtime record can omit identity fields since
   the app detail is matched again. Conflicting identities stop recovery.
   Provisioning requires a fresh challenge-bound verdict with a trusted
   manifest and a handshake-bound guest key, plus a matching push result for
   every declared secret name. The challenge doubles as a public synthetic
   token identifier. No token is generated or transmitted.
3. Require a second fresh running verdict and the same TLS peer key and
   token identifier on the completed three-chunk stream. A buffered reply
   with less than 500 ms between the first and last chunk fails.
4. Simulate an uncertain reboot. A `running` or `starting` report leaves
   the outcome unknown. Observe `awaiting-secrets` again, verify
   the same VM, Compose and manifest with a rotated guest key, reprovision
   with a fresh identifier and verify a second stream. Never retry reboot.
5. Supply `--check-cleanup VM_ID` with a fresh identity snapshot to simulate
   a single delete. This works even after a guest failure. From then on,
   the only valid observations are VM decommissioning followed by separate
   VM and IPv4 reports for that ID, both explicitly returning `public_ip: null`.
   The VM ID must match on the VM record and on the scoped IPv4 response
   when supplied. A decommissioning VM or an attached lease stays pending.
   A missing app, missing release field or timeout leaves cleanup unconfirmed.
   Billing still needs an independent check in Compute Usage.

[EC2 supports idempotent launches with client tokens](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html).
We have not confirmed an equivalent guarantee for
[Hippius App Engine](https://github.com/thenervelab/hippius-doc/blob/main/docs/use/compute/app-engine/deploy.md).
The rehearsal therefore stops on uncertainty, even when a missing response
means the operator needs to investigate manually.

## Check access and recovery

In this section, `gmcli` means the preview binary at `target/debug/gmcli`.
Read-only checks prefer the signed-in `hippius` executable
([renamed in v0.29.0](https://github.com/thenervelab/hippius-cli/releases/tag/v0.29.0))
and use legacy `hipc` only if `hippius` is absent. They check the version before forwarding credentials. Use the official stable 0.x CLI from 0.29.0 onward or `hipc` 0.25.1 through 0.28.x. A failed command never
switches executables. The pilot used `hipc` 0.25.1. The renamed executable
has only been exercised with offline test doubles here. Select the intended
profile, account and project with `HIPPIUS_PROFILE`, `HIPPIUS_ACCOUNT` and
`HIPPIUS_PROJECT`. Confirm that the profile can read compute and billing data.

```sh
gmcli init --cloud hippius --region FR
gmcli doctor --cloud hippius --region FR
```

`init` lists resume commands for saved plans on the selected network. If there
are none, it suggests a preparation command with an unused local name.
It then runs the same checks as `doctor`.
These check beta access, TLS and owner-secret capabilities, image and index
availability, Small placement, public IPv4, quotas and the configured funding
requirement. An unavailable project stops here. A successful response only
establishes that these checks passed.

The preview verifies the [Hippius release index protocol](https://github.com/thenervelab/hippius-cli/blob/v0.29.0/crates/hippius/src/app_verify/manifest.rs)
with the [pinned public release key](https://github.com/thenervelab/hippius-cli/blob/v0.29.0/crates/hippius/src/app_verify/fetch.rs).
It requires a signed v1 or v1_1 head no older than seven days and at most
five minutes ahead. It checks the compact index digest, v1_1 entry count
and Merkle root, pinned entry signatures and revocations. At least one
pinned manifest must remain. This establishes index availability only.
It does not approve any particular image, verify firmware or check on-chain
withdrawals.

Keep `hippius-index-head.json` in the preview config directory. The first
fresh signed head establishes the local rollback floor for both networks.
Changing or deleting this directory loses that history. A signed withdrawal
is saved even if the index download fails. A corrupt cache, older sequence
or issue time, schema downgrade, conflicting sequence or removed withdrawal
stops preflight.

The [OpenRouter credits endpoint](https://openrouter.ai/docs/api/api-reference/credits/get-remaining-credits)
documents permission-dependent balance visibility. Here an explicitly hidden
balance prompts a billing access check. A missing or malformed balance,
disabled runway gate or invalid price also stops preflight. A visible
balance must cover current usage plus Small and IPv4 for all runway hours,
using integer credit base units. No confirmation flag overrides this check.

- Without `--prepare-only` or `--launch-canary`, deploy and add also check live
  app names and registry capacity before refusing launch. Preflight counts
  live registry workers and linked Hippius VMs pending registration against
  the 16-worker limit. Offline preparation permits up to 16 Hippius plans
  per network regardless of local Phala record count. It reserves no capacity.
- `gmcli worker list` shows registry health and local plans. It attempts a
  bounded read of linked VMs and labels the reported runtime state unverified.
  `awaiting-secrets` means a fresh guest verification is needed.
- `gmcli worker resume NAME --vm-id ID` can link an existing test VM when
  its ID, app name and Compose SHA-256 match. Check the project and ID first.
  The CLI saves the immutable link before checking runtime health. If that
  check fails, the link and keys stay protected. Retry `gmcli worker resume NAME`.
  These checks establish neither ownership nor guest integrity.
- Add `--wait-ip` to `worker resume` to poll read-only VM and public IP
  records every five seconds for up to six minutes. Like
  [EC2's guidance for delayed resource visibility](https://docs.aws.amazon.com/ec2/latest/devguide/eventual-consistency.html),
  the preview repeats observations after a delay. A running VM and its
  nested `public_ip.address` must agree, with `state` set to `applied` and
  a valid, nonfuture `applied_at`. A lagging `network_ready` is allowed.
  The CLI rechecks the app identity and any reported address. It makes no
  guest connection. A timeout preserves the VM link for a later check.
- `gmcli worker remove NAME --keep-cvm` permanently discards an **unlinked**
  local plan and its keys. Use it only if the keys are no longer needed.
  Linked plans and all canary records are protected against local discard.
  Existing Phala teardown is unchanged.

## Operator canary

This opt-in experiment needs an approved, pullable Linux AMD64 testnet
image. Keep the local lab image private. The measured
`--testnet-canary` entrypoint accepts only
a disposable node key and the synthetic OpenAI fixture. Envoy validates
the node key, one explicit OpenAI provider and one matching slot, then
returns a fixed SSE completion without contacting a provider. Run
`scripts/hippius-local.sh --testnet` before any paid run.

**The command below creates a billable Small VM and public IP.** Use only
after approval. Use a separate preview config logged into the default SayGM
testnet registry and an official `hippius 0.33.0` profile with the required
compute access. The login and roster origins must match. Only a loopback
address on `127.0.0.1` is also allowed for the isolated rehearsal.
Set `HIPPIUS_PROFILE`, `HIPPIUS_ACCOUNT` and `HIPPIUS_PROJECT` explicitly.
Unset token, billing and API URL overrides. Canary commands pin the official
API even if the named profile specifies another server. Set `GM_HIPPIUS_TESTNET_IMAGE`
to the reviewed `ghcr.io/taostat/gm-miner@sha256:<digest>` reference.
The combined price check rejects quotes above 0.049 credits per hour.
Charges continue for as long as the VM remains billable.
If balance is explicitly hidden, only an authorized operator accepting that
uncertainty may set `GM_HIPPIUS_ALLOW_HIDDEN_BALANCE=1`. This skips only the
balance comparison. The CLI still requires a valid current commitment, an
enabled funding gate and a positive runway. Missing fields stop the launch.

```sh
gmcli --network testnet worker add --cloud hippius --region NL \
  --app-name canary-01 --image-ref "$GM_HIPPIUS_TESTNET_IMAGE" \
  --launch-canary "$HIPPIUS_PROJECT" --yes
```

Use `deploy` in place of `worker add` for the first worker on an empty
testnet roster. The CLI checks a dry-run plan, records the owner key and
intent under the config lock, then issues one create. A pause caught before
invocation clears only that unsubmitted reservation. The CLI saves a returned
VM ID before any further network calls. Preserve this config.
A lost reply can mean billing has started. Never repeat create under a new
name to resolve uncertainty.

- Run `gmcli --network testnet worker resume canary-01` to reconcile the
  exact app, VM, Small flavor, region and measured Compose. It can save
  the local VM link but performs no cloud writes. The CLI checks
  [`placed_region`](https://github.com/thenervelab/hippius-cvm/blob/5a21744f24187cf3c24024d66c222b01252b0604/docs/design/egress-and-bandwidth.md#L736-L742)
  first and falls back to `region` when the former is missing or null.
  Both fields must match the plan wherever they have a value. The VM,
  App or matching App listing must confirm placement. IP edge and
  bandwidth regions never count. If the name is ambiguous, independently confirm
  the correct ID in Apps before passing `--vm-id ID`.
- After confirming the existing VM, add `--provision-canary` to resume
  owner delivery on a guest awaiting secrets. It never creates a VM.
  After IPv4 assignment the CLI allows up to two minutes for a starting
  guest. It rechecks placement and scope before delivery and stages the
  owner key and synthetic secrets in a private temporary directory.
  See [recovery](#recover-after-a-reboot) for the running guest checks.
- Add `--dist-dir /private/path` to export the public Compose and
  `--gateway-fixture /private/path/fixture.json` to write the disposable
  node key, slot and Compose digest to a new private file. Never transfer
  the owner PEM or the CLI config to a verifier.
- Create `~/.config/saygm/hippius-provisioning.paused` to block new
  creates and provisioning while keeping recovery reads available. It
  cannot cancel an in-flight operation or stop billing. It leaves explicit
  canary removal available.

### Supply a candidate for independent verification

Use a private directory and a fresh absolute path for each export.

```sh
gmcli --network testnet worker resume canary-01 --canary-candidate "$DIR/candidate.json"
```

The CLI checks the linked App and VM before writing the candidate. It
includes the App name, VM ID, planned region, image, public owner key and
Compose digest. Each operator must separately approve the candidate and
confirm the current assignment with read-only Compute access. The file
contains no IP approval, receipt, credentials or private keys. Pass
`--gateway-fixture` in a separate invocation, keeping that private file
only on the gateway.

### Recover after a reboot

Memory-only secrets disappear at reboot. Check `worker list` or run
`gmcli --network testnet worker resume canary-01` for a read-only runtime
report. These commands print an action when a linked canary reports
`awaiting-secrets`. This is a local alert when you check the worker.
There is no background polling or external notification.

```sh
gmcli --network testnet worker resume canary-01 --provision-canary
```

Use the original preview config, approved image and Hippius scope. The CLI
rechecks the linked VM and applied address. It rechecks the lease before
delivery and around verification, including its application time to catch
reassignment to the same address. Any conflicting account or project in
the app, VM, runtime or lease records stops the operation.
For an awaiting guest, the
pinned Hippius CLI verifies a fresh TLS session on port 9443 and delivers
the synthetic keys on that same session. A running guest skips delivery.
In both cases `apps verify` must produce fresh channel-bound running evidence
for this VM and local Compose. After delivery the verified guest key must
match the push receipt. With a previous verified boot, recovery also requires
the same manifest and a rotated guest key. Older plans without a verified
boot establish a baseline on their first successful verification.
Refresh registry approval and recheck the gateway independently.

The CLI records delivery intent before the push. If interrupted, inspect
with plain `worker resume`. When the guest reports running, the provisioning
command can verify it without pushing again. If it still awaits secrets,
keep the config and investigate in Apps. The CLI refuses another push
while the outcome is uncertain.

### Remove a linked testnet canary

Stop independent gateway and registry checks and withdraw any external
approval first. Check the original profile, account, project, image and
exact VM ID in Apps. **The following command permanently deletes that VM
and its disks.** It requires an explicit testnet selection, the saved app
name and the full linked VM ID. It never contacts Phala or changes the
registry. Use only after approval.

```sh
gmcli --network testnet worker remove canary-01 --delete-canary "$VM_ID" --yes
```

The CLI checks Hippius's dry-run request paths and scope, matches the
owner-bound Compose digest, name, Small flavor, placement and VM ID, and
saves a deletion checkpoint before issuing one delete. A failed
preflight leaves the original link intact. After a lost reply or pending
release, **repeat the identical command with the same config** to check
the result. Once checkpointed, only reads are issued. Keep the config and
owner key if the delete might never have reached Hippius. Investigate in
Apps before any manual action.

The CLI clears that one record only when Compute reports the exact VM as
`decommissioned` and both the VM and its separate public-IP record return
explicit `public_ip: null`. A missing resource, timeout or delete receipt
alone leaves cleanup unconfirmed. Verify billing in Compute Usage and
revoke temporary access separately.

[OpenRouter](https://openrouter.ai/docs/guides/routing/provider-selection)
allows routing without fallback. We apply that choice to cloud operations
and refuse to switch providers on a failed check.
[EC2 termination](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/terminating-instances.html)
uses an explicit instance ID and exposes a terminal state. The pinned
[Hippius CLI](https://github.com/thenervelab/hippius-cli/releases/tag/v0.33.0)
documents attached IPv4 release with VM deletion in `compute vms delete --help`.
We check both records because a lease can still be billed until release.

### Offline index compatibility check

With an existing archive containing only the public `index-head.json` and
`index.json`, run the following to check exact publisher serialization,
signatures and revocations. This historical test skips current freshness
and leaves the preview cache untouched. Synthetic unit tests cover clock
limits and rollback.

```sh
GM_HIPPIUS_INDEX_ARCHIVE=/path/to/archive cargo test --locked --offline -p gmcli \
  --features hippius-preview --lib hippius::index::tests::published_index_wire_format \
  -- --ignored --exact
```

## Reconcile Phala records

When a worker is deregistered from another machine, its local record can
still occupy a name or block preparation of a first worker. Run
`gmcli worker reconcile` on the intended network. Review the listed workers
and check whether their CVMs are still running in Phala.

To archive the stale records, run `gmcli worker reconcile --archive-stale HOTKEY`
with the hotkey shown in the preview. The CLI reads the roster again.
It keeps provisional records and any worker whose ID or CVM is still in use.
A missing roster or mismatched hotkey stops the operation. Archived records
and keys stay under `archived_phala_workers` in the network's private config,
grouped by hotkey. Archiving leaves the registry and CVMs unchanged.
**Running CVMs can still incur charges.**

Like [Terraform's state removal preview](https://developer.hashicorp.com/terraform/cli/commands/state/rm),
this lets operators review local changes separately from cloud deletion.
The preview runs by default because the local record can contain the only
copy of a worker's node key.

## Build the testnet-only image

Run `./scripts/hippius-local.sh --testnet` from this checkout with Docker
Buildx and Linux AMD64 support. The test uses an internal Docker network,
checks that the listener rejects mainnet, development modes and unexpected
keys, and verifies HTTP/2 authentication, slot selection and the fixed
`data: [DONE]` response. It needs no cloud credentials or external test fixtures.

The `testnet` [Docker target](../image/Dockerfile.hippius) compiles a
[single-purpose binary](../image/hippius-testnet.rs). It keeps the Compose
path `/usr/local/bin/gmcli` but only accepts `hippius-start --testnet-canary`
with `GM_NETWORK=testnet`. Envoy has no upstream clusters. The default `lab`
target includes development tools and must stay local.

To prepare a candidate from a reviewed commit, build twice and test the
result by digest. Choose a new directory outside the checkout.

```sh
out="$HOME/hippius-testnet-$(git rev-parse --short HEAD)"
./scripts/hippius-image.sh --testnet "$out"
docker load -i "$out/1.tar"
digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest"])' "$out/verified.json")
./scripts/hippius-local.sh --testnet "$digest"
```

Check that `verified.json` records `target` as `testnet` and the intended
commit. These commands create local artifacts only. Publication requires a
review of the exact digest. [App Engine](https://docs.hippius.com/use/compute/app-engine/deploy)
must be able to pull it anonymously on every boot. Verify the served manifest
digest before deployment. Keep the standard Phala release and image approval
workflows separate.

## Test the guest listener locally

From the miner checkout, run `./scripts/hippius-local.sh` with Docker
Buildx and Linux AMD64 support. It builds `gm-miner-hippius:local` from
the development profile and checks that ordinary startup, missing keys and
unexpected test credentials all fail. This image has no release approval.

To run the streaming test, pass the directory containing the matching
`h2_lab.py` and `h2_mock.py` fixtures to the same script. Docker fetches
build dependencies first. The harness then uses an internal network,
publishes no ports and cleans up the test containers and network.
The images remain local.

The harness explicitly selects `hippius-start --local-test`. Only the
synthetic testnet fixtures can start Envoy. Envoy first checks the full
candidate with [offline validation](https://www.envoyproxy.io/docs/envoy/latest/operations/cli#cmdoption-mode).
The temporary configs live on a private tmpfs. The running listener only
routes chat requests to the mock. The lab simulates guest TLS termination
and forwards clear HTTP/2 to port 8080. It checks concurrent streams,
cancellation, connection reuse, node authentication and key slot selection.
A pass establishes local compatibility with this forwarding model.
Live ALPN negotiation and attestation still require a real guest.

### Rehearse both boots with the real local miner

Use the matching `gm/scripts/hippius` checkout with `peer_spki_sha256` in
`h2_lab.py`. Cache both images first with the single-boot test above, for
example `./scripts/hippius-local.sh ../gm/scripts/hippius`. Then run offline
from the miner checkout with a local Docker socket and the Cargo cache.

```sh
cargo build --offline --locked -p gmcli --features hippius-preview
python3 scripts/hippius-rehearsal.py --local-h2 ../gm/scripts/hippius
```

The runner uses fresh private CLI and Docker homes. It resolves the two local
tags once, runs by immutable image ID with pulls disabled and requires Docker
to expose a single-platform manifest digest for the miner. It checks that
digest against the prepared testnet Compose and checks the exported bytes
against the CLI journal. The registry name in the plan is a placeholder.
Nothing is published. Only the local harness adds `--local-test`, a mock
provider, private tmpfs and fixed synthetic key mounts. It never mounts the
CLI config or uses the generated node key.

Each boot gets new containers, an internal network and a new simulated TLS
terminator. Expect the following checks on **both** boots.

- Startup rejects a wrong key, a missing key and default serving.
- TLS 1.3 negotiates `h2`. Streams 1 and 3 reject missing authentication
  (401) and a bad slot (421). Streams 5, 7 and 9 deliver concurrent first
  deltas. Cancelling 5 releases 7 and 9. Stream 11 reuses that connection.
- The CLI checks the miner report and requires a different peer public key
  after recovery. Switching to the HTTP/1.1 fixture fails. Container and
  network cleanup must succeed before the runner accepts a report.

Only a complete run prints a final `local_h2` JSON record with the image,
Compose and peer key hashes. A new owner changes the Compose digest each run.
The peer hashes come from the lab handshakes. The runner copies them into
simulated verdicts, so this cannot verify an independent attestation. The
token identifiers, owner delivery, VM reboot, deletion and IP release are
also simulated. The default entrypoint still refuses to serve.

### Rebuild the private lab image

Run `scripts/hippius-image.sh /path/to/new-directory` with Docker Buildx and
Python 3. It builds the committed HEAD twice for Linux AMD64. Only Cargo
downloads are cached. Both builds use the same [timestamp for image layers](https://github.com/moby/buildkit/blob/master/docs/build-repro.md#source_date_epoch).
Keep `builder.txt` with `verified.json` to identify the builder, commit,
manifest and config. Compare the manifest digest across builds. The outer
tar archives may have different metadata. Load `1.tar` locally with
`docker load -i` and pass the verified digest to the cached lab.
Keep both archives private.

Only the separate operator package uses `hippius-start --pilot-test`.
It requires the executable under a private, process-owned `/tmp/gm`,
a disposable testnet node key, the fixed synthetic OpenAI key and a
memory-backed config directory. It routes only to a loopback mock.
Running the extracted binaries this way does not validate pulling or
booting the OCI image on App Engine.

[OpenRouter](https://openrouter.ai/docs/api/reference/streaming) documents
streaming and cancellation, and [OpenAI](https://developers.openai.com/api/docs/guides/streaming-responses)
documents incremental SSE. The mock withholds the final events until it
observes cancellation, so buffering fails without an arbitrary delay.
[NEAR AI](https://docs.near.ai/cloud/verification/) distinguishes hardware
evidence from matching the connection to it. This lab checks only the local
transport and recovery behavior.

## What remains before launch

The [v1 template](../cli/src/hippius_package/compose-v1.yaml.tmpl) binds the
network, image, public owner key and approved secret names. It requests
memory-only owner secrets, disables workload logs and declares only TLS 443
with ALPN `h2` to the internal miner port 8080. The default startup check reads approved files from
`/run/secrets`, validates keys and slots, renders Envoy in memory and exits.
The candidate listener expects the guest to terminate TLS. The Phala
listener retains its dstack TLS configuration.

Before serving, validate HTTP/2 streaming on the attested path, publish and
approve a Linux AMD64 image and guest policy, and implement fresh VM and
Compose verification on the same connection used for
[owner provisioning](https://github.com/thenervelab/hippius-doc/blob/main/docs/use/compute/app-engine/deploy.md#zero-knowledge-owner-secrets).
Complete registry verification, restart and teardown tests, and review the
[documented guest risks](https://github.com/thenervelab/hippius-doc/blob/main/docs/use/compute/app-engine/verify.md#residuals).
Phala retains its own KMS policy, release approvals and hash fixtures.

[OpenRouter](https://openrouter.ai/docs/guides/routing/provider-selection)
lets callers explicitly constrain providers and disable fallback. SayGM applies
that principle to hosting so a failed capacity check cannot silently move a
worker to a different trust domain. Operators repeat the cloud flag to keep old
scripts working. [NEAR AI](https://trust.near.ai/) makes verification evidence
visible to users. Here, displaying an App Engine status and authorizing secret
delivery remain separate decisions.
