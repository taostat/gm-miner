//! The deploy / worker / image-registration command flow.
//!
//! `gmcli deploy` (worker #1) and `gmcli worker add` (further capacity) share
//! the same Phala-CVM plumbing; they differ only in which registry endpoint
//! records the resulting worker. `register-image` re-registers worker #1 off a
//! deployed CVM, and `publish-image-version` computes an `ImageVersion` offline.

use anyhow::{bail, Context as _, Result};
use chrono::Utc;
use clap::Parser as _;

use gm_miner_cli::{
    bedrock_bindings::{BEDROCK_MANTLE_IMAGE_FEATURE, BEDROCK_RUNTIME_IMAGE_FEATURE},
    client::{RegistryClient, UPSTREAM_MODEL_ECHO_CAPABILITY},
    cloud_policy::{cloud_fence_required_for_image_recovery, cloud_fence_required_for_worker},
    config::{self, Config, WorkerRecord},
    dependency::{check_dependency_presence, ensure_dependency, PHALA},
    deploy::{
        delete_phala_cvm, fetch_all_versions, fetch_supported_versions, format_created_at,
        is_sha256_hex, normalize_hash, parse_phala_cvm_detail, parse_phala_cvm_endpoint,
        parse_phala_cvm_name, prepare_deploy_target, resolve_image_source, resolve_kms_root,
        resolve_registry_credentials, select_version, to_ratls_passthrough_endpoint, verify_hashes,
        CvmDeletion, ImageProvisioner, ImageSource, ImageVersion, KmsRoot, PhalaClient,
        PHALA_ENDPOINT_FIELD,
    },
    node_secret, slots, terms,
    types::{
        MinerStatus, WorkerCreateRequest, WorkerCreateResponse, WorkerEntry, WorkerListResponse,
    },
    workers::{is_secondary_live, worker_detail_lines},
};
#[cfg(hippius_preview)]
use gm_miner_cli::{notifications::escape_controls, table};

use crate::commands::persist::{
    persist_accepted_terms, persist_worker_record, remove_provisional_worker,
};
use crate::commands::status_error;
use crate::commands::streaming_check::{
    admission_baseline_for_registered_worker, deploy_registry_advisory,
    worker_attestation_snapshot, AdmissionBaseline,
};
use crate::{DeployFlags, PublishImageVersionFlags};

/// Parsed `gmcli deploy` arguments, grouped so the dispatch match arm
/// and the subcommand entry point do not need a long positional list.
pub(crate) struct DeployArgs {
    pub(crate) app_name: String,
    pub(crate) image_ref: Option<String>,
    /// The resolved staging directory used verbatim by every deploy step.
    /// Set once in `cmd_deploy_subcommand` from `--dist-dir` or the
    /// `dist/<app_name>` default, so no later step recomputes — and
    /// diverges from — it.
    pub(crate) project_dir: std::path::PathBuf,
    pub(crate) image_repo: Option<String>,
    pub(crate) image_tag: String,
    pub(crate) instance_type: String,
    pub(crate) disk_size: String,
    pub(crate) kms_contract_id: Option<String>,
    pub(crate) repo_root: Option<std::path::PathBuf>,
    pub(crate) version: Option<usize>,
    pub(crate) boot_timeout_secs: u64,
    /// Phala Cloud API key override (`--phala-api-key`), not persisted.
    pub(crate) phala_api_key: Option<String>,
    /// Suppress interactive prompts (`--yes`): the Phala key paste and the
    /// `phala` install offer.
    pub(crate) assume_yes: bool,
    /// Record terms acceptance non-interactively (`--accept-terms`).
    pub(crate) accept_terms: bool,
}

/// Which registry endpoint records the worker a deploy produces.
///
/// `First` is `gmcli deploy`: `POST /miners/register` creates the
/// hotkey identity and worker #1. `Add` is `gmcli worker add`:
/// `POST /miners/{hotkey}/workers` attaches further capacity to the named
/// hotkey, which `worker add` resolves and validates *before* any CVM work
/// so an unregistered hotkey fails fast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkerRegistration {
    First,
    Add { hotkey: String },
}

/// A throwaway [`Parser`] used to materialise [`DeployFlags`] with all its
/// clap defaults applied — the wizard's `deploy` step reuses the exact same
/// defaults a bare `gmcli deploy` would, with no flags passed.
///
/// [`Parser`]: clap::Parser
/// [`DeployFlags`]: crate::DeployFlags
#[derive(clap::Parser)]
struct DeployFlagsDefaults {
    #[command(flatten)]
    flags: DeployFlags,
}

/// Build a [`DeployFlags`] carrying clap's defaults, for the `init` wizard's
/// `deploy` step (equivalent to a bare `gmcli deploy`).
///
/// [`DeployFlags`]: crate::DeployFlags
pub(crate) fn default_deploy_flags() -> DeployFlags {
    DeployFlagsDefaults::parse_from(["gmcli deploy"]).flags
}

/// Resolve a [`DeployArgs`] from parsed CLI flags, computing the staging
/// directory once (`--dist-dir` or `dist/<app_name>`).
pub(crate) fn deploy_args_from_flags(flags: DeployFlags) -> DeployArgs {
    let project_dir = flags
        .dist_dir
        .unwrap_or_else(|| std::path::PathBuf::from("dist").join(&flags.app_name));
    DeployArgs {
        app_name: flags.app_name,
        image_ref: flags.image_ref,
        project_dir,
        image_repo: flags.image_repo,
        image_tag: flags.image_tag,
        instance_type: flags.instance_type.as_str().to_owned(),
        disk_size: flags.disk_size,
        kms_contract_id: flags.kms_contract_id,
        repo_root: flags.repo_root,
        version: flags.version,
        boot_timeout_secs: flags.boot_timeout_secs,
        phala_api_key: flags.phala_api_key,
        assume_yes: flags.yes,
        accept_terms: flags.accept_terms,
    }
}

/// Shared test fixture built from the command-line defaults.
#[cfg(test)]
pub(crate) fn default_test_deploy_args() -> DeployArgs {
    deploy_args_from_flags(default_deploy_flags())
}

/// Build and run the deploy subcommand from parsed CLI arguments.
///
/// Separated from `dispatch` to keep the match arm small.
pub(crate) async fn cmd_deploy_subcommand(
    cfg: Config,
    args: DeployArgs,
    registration: WorkerRegistration,
) -> Result<()> {
    #[cfg(hippius_preview)]
    if let Some(entry) = cfg.active_network_entry() {
        entry.check_phala_handle(&args.app_name)?;
    }
    let mut client = RegistryClient::new(cfg.clone());
    // Resolve the contract before Phala's interactive key prompt and credit
    // check. A registry that cannot authorize a KMS root should fail without
    // asking the operator to paste credentials or querying their balance.
    let kms_root = resolve_kms_root(&client, args.kms_contract_id.as_deref()).await?;
    // Keep KMS rejection first, then check live capacity before contacting Phala.
    #[cfg(hippius_preview)]
    if let WorkerRegistration::Add { hotkey } = &registration {
        let live = workers_for_hotkey(&mut client, hotkey).await?;
        if live.len() >= gm_miner_cli::hosting::WORKER_LIMIT {
            bail!(
                "Worker limit of {} reached. Remove a worker before adding capacity",
                gm_miner_cli::hosting::WORKER_LIMIT
            );
        }
    }
    // Phala gate: ensure the CLI is installed and resolve+validate the API key
    // before building the client. The key is scoped onto the `phala`
    // subprocesses via the client (never the global env), so it never reaches
    // the `git`/`docker` children of the image build.
    let phala_api_key = phala_preflight(&args).await?;
    let phala = gm_miner_cli::deploy::RealPhalaClient::new(
        args.app_name.clone(),
        args.project_dir.clone(),
        args.instance_type.clone(),
        args.disk_size.clone(),
        gm_miner_cli::deploy::DEFAULT_OS_IMAGE.to_owned(),
    )
    .with_api_key(phala_api_key);
    cmd_deploy_with_kms(
        &cfg,
        &mut client,
        &phala,
        DeploymentRequest {
            args: &args,
            registration: &registration,
            kms_root,
        },
    )
    .await
}

/// `gmcli worker add` — attach a new CVM to the existing hotkey.
///
/// Three checks run *before* any CVM work so a misuse fails fast rather than
/// after a multi-minute deploy:
///   1. Worker #1 must already be tracked locally. If this network has no
///      tracked workers (a fresh machine, or a legacy `node_secret` config not
///      yet migrated by a `deploy`), `worker add` would attach a secondary
///      worker to a hotkey whose worker #1 the CLI cannot even name; the
///      provisional upsert would also clear the legacy secret before worker #1
///      was ever migrated. Require a `deploy` first.
///   2. The `--app-name` must not already name a *registered* worker.
///      Reusing the default `gm-miner-1` (or any registered name) would make
///      [`node_secret::for_worker`] reuse that worker's secret and the
///      config upsert overwrite its record — two workers sharing a secret
///      and the original left untracked. A provisional record (one whose
///      registration never completed, so its `worker_id` is empty) is *not*
///      a duplicate: re-running `worker add` with that name retries it.
///   3. The hotkey is resolved from `/miners/me` up front; `worker add`
///      requires an already-registered hotkey, so a 404 here fails before
///      the CVM is created (unlike `deploy`, which registers the hotkey).
///
/// [`node_secret::for_worker`]: gm_miner_cli::node_secret::for_worker
pub(crate) async fn cmd_worker_add(cfg: Config, args: DeployArgs) -> Result<()> {
    if cfg
        .active_network_entry()
        .is_none_or(|e| e.workers.is_empty())
    {
        bail!(
            "no worker #1 is tracked on this network yet; run `gmcli deploy` \
             first to register (or migrate) worker #1, then `gmcli worker \
             add` for further capacity"
        );
    }
    if let Some(existing) = cfg
        .active_network_entry()
        .and_then(|e| e.worker_by_app_name(&args.app_name))
    {
        if !existing.worker_id.is_empty() {
            bail!(
                "a worker named '{}' is already registered on this network; \
                 pass a distinct --app-name (e.g. --app-name gm-miner-2) so the \
                 new worker gets its own CVM and node secret",
                args.app_name
            );
        }
        // A provisional record with a real app_id is a CVM that launched but
        // whose registry POST never landed. Re-running `worker add` would
        // deploy a *second* CVM and orphan the first. Point the operator at
        // `worker remove`, which clears the local record and deletes that CVM,
        // so the retry starts clean.
        if !existing.app_id.is_empty() {
            bail!(
                "worker '{}' has a CVM ({}) that was deployed but never \
                 registered. `worker add` would launch a second CVM and orphan \
                 it. Clear the stale record first:\n  gmcli worker remove {}\n\
                 (which also deletes that CVM), then re-run \
                 `gmcli worker add --app-name {}`.",
                args.app_name,
                existing.app_id,
                existing.app_id,
                args.app_name
            );
        }
        // An empty-app_id provisional stub that belongs to `deploy` (a primary
        // attempt, flag unset) must not be retried through `worker add` — that
        // would reuse worker #1's in-flight secret as a secondary. Send it back
        // to `deploy`. Only a provisional *secondary* stub retries here. The
        // stub has no app_id, so `worker remove` cannot delete a CVM by ID:
        // `--keep-cvm` discards it cleanly and names the CVM to look for.
        if !existing.provisional_secondary {
            bail!(
                "'{}' is an in-flight worker #1 deploy, not a secondary worker; \
                 retry it with `gmcli deploy --app-name {}`, or \
                 `gmcli worker remove {} --keep-cvm` to discard the stub \
                 (check `phala cvms list` for a CVM named '{}')",
                args.app_name,
                args.app_name,
                args.app_name,
                args.app_name
            );
        }
    }

    let mut client = RegistryClient::new(cfg.clone());
    client.preflight_auth().await?;
    let hotkey = fetch_hotkey(&mut client).await?;

    cmd_deploy_subcommand(cfg, args, WorkerRegistration::Add { hotkey }).await
}

/// Real [`ImageProvisioner`]: resolves the digest-pinned image ref a deploy
/// renders into its compose file.
///
/// The default (`source` = [`ImageSource::Prebuilt`]) returns the gm-published,
/// registry-supported ref as-is — a normal miner never builds. The build arm
/// (`source` = [`ImageSource::Build`]) is the explicit `--image-repo` opt-in:
/// the image is built with `docker buildx --push` to that public repo (Phala
/// Cloud pulls from there) and the pushed digest is pinned.
struct PublicRegistryProvisioner<'a> {
    args: &'a DeployArgs,
    source: ImageSource,
}

impl ImageProvisioner for PublicRegistryProvisioner<'_> {
    fn provision(&self) -> Result<String> {
        use gm_miner_cli::image;

        let args = self.args;

        if let ImageSource::Prebuilt { image_ref, .. } = &self.source {
            println!("Using pre-built image ref (skipping local build): {image_ref}");
            return Ok(image_ref.clone());
        }

        let repo = args.image_repo.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "no image repo set; pass --image-repo <registry/owner/gm-miner> \
                 (or set GM_IMAGE_REPO) so the miner image can be pushed to a \
                 public registry, or pass --image-ref to use a pre-built image"
            )
        })?;

        image::preflight_tools()?;

        let repo_root = args
            .repo_root
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let coords = image::ImageCoordinates::new(repo, &args.image_tag);

        let image_version = git_short_sha(&repo_root);
        println!("Building and pushing the miner image to {repo} ...");
        image::build_and_push_image(&coords, &image_version, &repo_root)
    }
}

/// Resolve the short git commit SHA of `repo_root` for the image version
/// (`GM_IMAGE_VERSION` build arg), falling back to `"unknown"`.
fn git_short_sha(repo_root: &std::path::Path) -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Reject a plain `gmcli deploy` aimed at a registered *secondary* worker.
///
/// `deploy` registers worker #1 via `/miners/register`, which refreshes the
/// miner's oldest *live* worker. Pointed at the `--app-name` of a live
/// secondary worker it would overwrite worker #1 in the registry and corrupt
/// the mapping. A re-deploy of worker #1 (or a brand-new, untracked
/// `--app-name`, or a provisional record from an in-flight/failed deploy being
/// retried) is fine.
///
/// Which worker is #1 is read from the registry (`GET /miners/{hotkey}/workers`
/// via [`fetch_live_workers`]), never from a local record's position: local
/// records are never pruned when the registry deregisters a worker, so a dead
/// CVM can sit at local position 1 indefinitely while the registry's worker #1
/// is a later record. A positional guard called that live worker "secondary"
/// and refused to redeploy the operator's only serving worker.
pub(crate) async fn reject_secondary_worker_deploy(
    cfg: &Config,
    client: &mut RegistryClient,
    registration: &WorkerRegistration,
    app_name: &str,
) -> Result<()> {
    if *registration != WorkerRegistration::First {
        return Ok(());
    }
    // An untracked `--app-name` is a fresh worker #1 (or a replacement for it):
    // nothing to overwrite, and no reason to call the registry.
    let Some(tracked) = cfg
        .active_network_entry()
        .and_then(|e| e.worker_by_app_name(app_name))
    else {
        return Ok(());
    };
    // A record the registry has never seen (no `worker_id`) is classified by
    // its local flag alone — no round-trip can say anything about it.
    let live = if tracked.worker_id.is_empty() {
        Vec::new()
    } else {
        fetch_live_workers(client).await?
    };

    if is_secondary_live(tracked, &live) {
        bail!(
            "'{app_name}' is a secondary worker; `deploy` and `register-image` \
             only (re-)register worker #1. To replace this worker, \
             `gmcli worker remove <worker_id>` then `gmcli worker add \
             --app-name {app_name}`."
        );
    }
    Ok(())
}

/// The hotkey's live workers, as the registry sees them.
///
/// The source of truth for which workers exist: the registry deregisters
/// workers (and the operator removes them) without the local `workers` list
/// ever being pruned, so only this list can say which worker is #1.
///
/// An operator with no miner row yet (404 on `/miners/me`) — or a hotkey the
/// registry lists no workers for — has no live workers, which is an empty list,
/// not an error. Any other failure is propagated: `deploy` cannot proceed
/// without the registry anyway, and guessing here is what corrupts worker #1.
pub(super) async fn fetch_live_workers(client: &mut RegistryClient) -> Result<Vec<WorkerEntry>> {
    let resp = client
        .get(gm_miner_cli::client::ME_PATH)
        .await
        .context("GET /miners/me")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "could not read your miner record from {} ({status}): {body}",
            gm_miner_cli::client::ME_PATH
        );
    }
    let miner: MinerStatus = resp.json().await.context("parse /miners/me response")?;

    workers_for_hotkey(client, &miner.hotkey).await
}

async fn workers_for_hotkey(client: &mut RegistryClient, hotkey: &str) -> Result<Vec<WorkerEntry>> {
    let path = format!("/miners/{hotkey}/workers");
    let resp = client
        .get(&path)
        .await
        .with_context(|| format!("GET {path}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!("could not list your registered workers ({status}): {body}");
    }
    let list: WorkerListResponse = resp.json().await.context("parse worker list response")?;
    Ok(list.workers)
}

/// Reject a deploy whose `--app-name` already names a CVM in the operator's
/// Phala Cloud workspace.
///
/// `phala deploy --name` refuses to reuse a name (`A CVM with name '<name>'
/// already exists in this workspace`), so such a deploy dies *after* the image
/// build and the provider keys have been staged. Catching it up front turns
/// that into one actionable instruction.
///
/// The preflight never deletes the colliding CVM: it may be a running worker,
/// and the delete destroys it and its encrypted env, so it stays the
/// operator's explicit act.
pub(crate) fn reject_existing_cvm(app_name: &str, existing_app_id: Option<&str>) -> Result<()> {
    let Some(app_id) = existing_app_id else {
        return Ok(());
    };
    bail!(
        "a Phala CVM named '{app_name}' already exists (app_id {app_id}), and \
         `phala deploy` cannot reuse a CVM name — this deploy would fail.\n  \
         Tear the old CVM down first (this destroys that CVM and its encrypted \
         env, and it stops serving until the redeploy finishes; gmcli re-uploads \
         your provider keys and reuses the worker's node secret):\n    \
         phala cvms delete {app_id}\n  \
         then re-run this command."
    );
}

/// Probe Phala Cloud for a CVM already using this deploy's `--app-name` and
/// reject the deploy if there is one. Runs before any image build or terms
/// prompt, so the failure costs nothing.
fn preflight_cvm_name(phala: &dyn PhalaClient, app_name: &str) -> Result<()> {
    let existing = phala
        .existing_cvm_app_id()
        .with_context(|| format!("check whether a Phala CVM named '{app_name}' already exists"))?;
    reject_existing_cvm(app_name, existing.as_deref())
}

/// The registry `worker_id` of the record already tracked under `app_name`,
/// or empty if none. A redeploy carries this through its provisional stubs so
/// a mid-deploy failure can't erase a still-registered worker's id.
pub(crate) fn existing_worker_id_for(cfg: &Config, app_name: &str) -> String {
    cfg.active_network_entry()
        .and_then(|e| e.worker_by_app_name(app_name))
        .map(|w| w.worker_id.clone())
        .unwrap_or_default()
}

/// The Phala prerequisite gate, run at the start of every deploy.
///
/// Ensures the `phala` CLI is installed (offering to install it), then resolves
/// the Phala Cloud API key (flag → env → config → interactive paste, persisted)
/// and validates it — including a credit-balance check — against the Phala
/// Cloud API. Both run before any irreversible CVM work so a missing CLI, a
/// bad key, or an empty balance fails fast.
///
/// Returns the validated key so the caller can scope it onto the `phala`
/// subprocesses only (never the global process env, which the `git`/`docker`
/// children of the image build would inherit). `None` means the operator is
/// already authenticated via `phala` CLI login — that session is reused and
/// there is no key to pass.
async fn phala_preflight(args: &DeployArgs) -> Result<Option<String>> {
    ensure_dependency(&PHALA, args.assume_yes)?;
    gm_miner_cli::phala::resolve_key(args.phala_api_key.as_deref(), args.assume_yes).await
}

/// Whether the deploy target is a slot-capable image.
///
/// Capability comes from the supported row matching the selected KMS root
/// and deployed image measurement. An image the registry cannot vouch for
/// (or a local build without an approved row) is treated as legacy so a
/// multi-key env cannot reach an entrypoint without slot support.
fn image_is_slot_capable(args: &DeployArgs, approved: &ImageVersion) -> bool {
    // Mirrors `resolve_image_source` precedence exactly: an explicit
    // --image-ref wins over --image-repo, which wins over the approved
    // row's default ref. The capability verdict must describe the image
    // that actually deploys.
    if let Some(explicit) = args.image_ref.as_deref() {
        return approved.image_ref.as_deref() == Some(explicit) && approved.slot_capable();
    }
    if args.image_repo.is_some() {
        return false;
    }
    approved.slot_capable()
}

/// Whether the root-matched image row carries the cloud model-binding feature.
fn image_is_cloud_binding_capable(args: &DeployArgs, approved: &ImageVersion) -> bool {
    if let Some(explicit) = args.image_ref.as_deref() {
        return approved.image_ref.as_deref() == Some(explicit) && approved.cloud_binding_capable();
    }
    if args.image_repo.is_some() {
        return false;
    }
    approved.cloud_binding_capable()
}

/// Whether the root-matched image row carries the dynamic Bedrock binding
/// adapter stamp. Generic cloud model-hop support does not authorize Bedrock.
fn image_is_bedrock_mantle_capable(args: &DeployArgs, approved: &ImageVersion) -> bool {
    image_is_approved_with(args, approved, BEDROCK_MANTLE_IMAGE_FEATURE)
}

/// Whether the exact approved image reference carries `feature` and valid measurements.
fn image_is_approved_with(args: &DeployArgs, approved: &ImageVersion, feature: &str) -> bool {
    if (args.image_ref.is_none() && args.image_repo.is_some())
        || approved.status != "supported"
        || !approved.has_feature(feature)
    {
        return false;
    }
    let Some(image_ref) = approved
        .image_ref
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    else {
        return false;
    };
    if args
        .image_ref
        .as_deref()
        .is_some_and(|explicit| explicit != image_ref)
    {
        return false;
    }
    let compose_hash = normalize_hash(&approved.compose_hash);
    let os_hash = normalize_hash(&approved.os_image_hash);
    is_sha256_hex(&compose_hash) && is_sha256_hex(&os_hash)
}

/// Whether the root-matched image row carries the Bedrock Runtime adapter
/// stamp for the exact image that will deploy.
fn image_is_bedrock_runtime_capable(args: &DeployArgs, approved: &ImageVersion) -> bool {
    image_is_approved_with(args, approved, BEDROCK_RUNTIME_IMAGE_FEATURE) && approved.slot_capable()
}

/// Keep every worker registration path behind the registry's authoritative
/// model-echo admission fence. The image feature is checked separately after
/// the approved image version is selected; this check protects the registry
/// call itself from an older registry that would treat cloud provenance as an
/// ordinary offer.
async fn require_cloud_registration_capability(
    client: &mut RegistryClient,
    backends: &std::collections::BTreeMap<String, String>,
    operation: &str,
) -> Result<()> {
    if backends.is_empty() {
        return Ok(());
    }
    require_registry_model_echo_capability(client, operation).await
}

/// Apply the registration fence using both the worker being (re-)registered's
/// recorded provenance and the current selector-derived map. An empty current
/// map is not enough to bypass a cloud or unknown historical record.
async fn require_cloud_registration_capability_for_worker(
    client: &mut RegistryClient,
    config: &Config,
    app_name: &str,
    backends: &std::collections::BTreeMap<String, String>,
    operation: &str,
) -> Result<()> {
    if !cloud_fence_required_for_worker(config, app_name, backends) {
        return Ok(());
    }
    if backends.is_empty() {
        require_registry_model_echo_capability(client, operation).await
    } else {
        require_cloud_registration_capability(client, backends, operation).await
    }
}

async fn require_registry_model_echo_capability(
    client: &mut RegistryClient,
    operation: &str,
) -> Result<()> {
    client
        .require_capability(UPSTREAM_MODEL_ECHO_CAPABILITY)
        .await
        .with_context(|| {
            format!("cloud worker {operation} requires registry capability upstream-model-echo")
        })
}

/// Resolve the image source (default = the gm-published `supported_image_ref`,
/// overridden by `--image-ref`, built locally for `--image-repo`), provision
/// it, and render the compose template around the resulting digest-pinned ref.
///
/// Whether the image needs pull credentials is decided later by an anonymous
/// registry probe ([`resolve_registry_credentials`]), not from any flag here.
fn resolve_and_render_target(
    cfg: &Config,
    args: &DeployArgs,
    supported_image_ref: Option<&str>,
) -> Result<gm_miner_cli::deploy::DeployTarget> {
    let source = resolve_image_source(
        args.image_ref.as_deref(),
        args.image_repo.as_deref(),
        supported_image_ref,
    )?;
    // The flag-less default deploys the registry-supported image; surface it
    // so the operator sees which image a bare `deploy` is using.
    if args.image_ref.is_none() && args.image_repo.is_none() {
        if let ImageSource::Prebuilt { image_ref } = &source {
            println!("Deploying the registry-supported image: {image_ref}");
        }
    }
    prepare_deploy_target(
        &PublicRegistryProvisioner { args, source },
        cfg.active_network(),
    )
}

#[cfg(test)]
pub(crate) async fn cmd_deploy(
    cfg: &Config,
    client: &mut RegistryClient,
    phala: &dyn PhalaClient,
    args: &DeployArgs,
    registration: &WorkerRegistration,
) -> Result<()> {
    let kms_root = resolve_kms_root(client, args.kms_contract_id.as_deref()).await?;
    cmd_deploy_with_kms(
        cfg,
        client,
        phala,
        DeploymentRequest {
            args,
            registration,
            kms_root,
        },
    )
    .await
}

async fn resolve_supported_target(
    cfg: &Config,
    args: &DeployArgs,
) -> Result<(Vec<ImageVersion>, gm_miner_cli::deploy::DeployTarget)> {
    let registry_url = cfg.api_url();
    println!("Fetching approved image versions from {registry_url} ...");
    let versions = fetch_supported_versions(&registry_url).await?;
    let release = select_version(&versions, args.version)?;
    println!(
        "Selected version {}  ({})",
        release.notes.as_deref().unwrap_or("<no notes>"),
        format_created_at(&release.created_at)
    );
    let target = resolve_and_render_target(cfg, args, release.image_ref.as_deref())?;
    Ok((versions, target))
}

struct DeploymentRequest<'a> {
    args: &'a DeployArgs,
    registration: &'a WorkerRegistration,
    kms_root: KmsRoot,
}

async fn cmd_deploy_with_kms(
    cfg: &Config,
    client: &mut RegistryClient,
    phala: &dyn PhalaClient,
    request: DeploymentRequest<'_>,
) -> Result<()> {
    let DeploymentRequest {
        args,
        registration,
        kms_root,
    } = request;
    let keys = deploy_preflight(cfg, client, phala, args, registration).await?;
    let worker_backends = keys.worker_backends();
    require_cloud_registration_capability_for_worker(
        client,
        cfg,
        &args.app_name,
        &worker_backends,
        "registration",
    )
    .await?;
    let (versions, target) = resolve_supported_target(cfg, args).await?;
    // Reject an unsupported compose before creating the CVM.
    let expected_compose_hash = gm_miner_cli::compose_hash::compute_compose_hash(
        &target.image_ref,
        cfg.resolved_network(),
        kms_root.key_provider_id()?,
    )?;
    let root_approved = approved_version_for_root(
        &versions,
        &expected_compose_hash,
        gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH,
        &target.image_ref,
    )?;
    if !worker_backends.is_empty() && !image_is_cloud_binding_capable(args, root_approved) {
        anyhow::bail!(
            "cloud upstreams require a registry-approved image with the `upstream-model-hop` \
             feature; select an image with cloud model binding or wait for this image to be admitted"
        );
    }
    require_bedrock_policy_image(keys, args, root_approved)?;
    let mut record = prepare_worker_record(
        cfg,
        args,
        registration,
        WorkerRecordInput {
            keys,
            slot_capable: image_is_slot_capable(args, root_approved),
            backends: worker_backends,
        },
    )?;
    println!("Resolved miner image: {}", target.image_ref);
    let registry_creds = resolve_registry_credentials(&target.image_ref).await?;
    println!(
        "Deploying to Phala Cloud (boot timeout: {}s) ...",
        args.boot_timeout_secs
    );
    let actual = phala.deploy(
        kms_root.contract_id()?,
        &target.rendered_compose,
        keys,
        &record.node_secret,
        registry_creds.as_ref(),
        args.boot_timeout_secs,
    )?;
    // Persist the app id before fallible hash checks so failed deploys remain recoverable.
    record.app_id.clone_from(&actual.app_id);
    persist_worker_record(cfg.active_network(), record.clone())?;
    println!("Verifying hashes against registry approval ...");
    let verified = verify_hashes(&actual.hashes, root_approved)?;
    println!("  compose_hash  : OK ({})", verified.compose_sha256);
    println!("  os_image_hash : OK ({})", verified.os_image_hash);
    println!("Registering worker with the registry ...");
    let (hotkey, baseline_snapshot) =
        resolve_worker_admission_context(cfg, client, registration).await;
    let baseline = register_worker_and_resolve_admission_baseline(
        client,
        registration,
        &WorkerImageArgs {
            compose_hash: &verified.compose_sha256,
            os_image_hash: &verified.os_image_hash,
            endpoint: &actual.endpoint,
            node_secret: Some(&record.node_secret),
            backends: record.backends.as_ref(),
            provider_slots: record.provider_slots.as_ref(),
            accepted_terms_version: Some(terms::CURRENT_TERMS_VERSION),
        },
        &mut record.worker_id,
        baseline_snapshot.as_ref(),
    )
    .await?;
    record.provisional_secondary = false;
    persist_worker_record(cfg.active_network(), record.clone())?;
    print_deploy_summary(&record.worker_id, &actual.app_id, registration);
    deploy_registry_advisory(client, cfg, hotkey.as_deref(), &record.worker_id, baseline).await;
    Ok(())
}

async fn resolve_worker_admission_context(
    cfg: &Config,
    client: &mut RegistryClient,
    registration: &WorkerRegistration,
) -> (
    Option<String>,
    Option<std::collections::HashMap<String, Option<String>>>,
) {
    let hotkey = match registration {
        WorkerRegistration::Add { hotkey } => Some(hotkey.clone()),
        WorkerRegistration::First => match cfg.token_hotkey() {
            Some(hotkey) => Some(hotkey),
            None => fetch_hotkey(client).await.ok(),
        },
    };
    let snapshot = if let Some(hotkey) = hotkey.as_deref() {
        worker_attestation_snapshot(client, hotkey).await
    } else {
        None
    };
    (hotkey, snapshot)
}

fn require_bedrock_policy_image(
    keys: &gm_miner_cli::config::ProviderKeys,
    args: &DeployArgs,
    approved: &gm_miner_cli::deploy::ImageVersion,
) -> Result<()> {
    if keys.anthropic_upstream.as_deref() == Some("bedrock")
        && keys.bedrock_api_key.is_some()
        && !image_is_bedrock_mantle_capable(args, approved)
    {
        anyhow::bail!(
            "Bedrock Mantle requires a registry-approved image with the `bedrock-mantle-model-bindings-v1` \
             feature; old or locally built images cannot serve this route"
        );
    }
    if keys.bedrock_runtime_access_key_id.is_some()
        && !image_is_bedrock_runtime_capable(args, approved)
    {
        anyhow::bail!(
            "Bedrock Runtime requires a registry-approved image with the \
             `bedrock-runtime-bindings-v1` and `upstream-key-slots` features; old or locally built images cannot serve \
             this route. No CVM was created"
        );
    }
    Ok(())
}

/// Find the supported release row for the selected image and KMS root.
fn approved_version_for_root<'a>(
    versions: &'a [ImageVersion],
    expected_compose_hash: &str,
    expected_os_image_hash: &str,
    image_ref: &str,
) -> Result<&'a ImageVersion> {
    let expected_hash = normalize_hash(expected_compose_hash);
    let os_image_hash = normalize_hash(expected_os_image_hash);
    versions
        .iter()
        .find(|version| {
            version.status == "supported"
                && normalize_hash(&version.compose_hash) == expected_hash
                && normalize_hash(&version.os_image_hash) == os_image_hash
                && version.image_ref.as_deref() == Some(image_ref)
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "the local compose hash does not match an approved release for the chosen KMS root (expected compose hash: {expected_hash}). Update gmcli or choose a supported --version. No CVM was created"
            )
        })
}

async fn deploy_preflight<'a>(
    cfg: &'a Config,
    client: &mut RegistryClient,
    phala: &dyn PhalaClient,
    args: &DeployArgs,
    registration: &WorkerRegistration,
) -> Result<&'a gm_miner_cli::config::ProviderKeys> {
    // Refuse unusable registry auth before any irreversible CVM work.
    client.preflight_auth().await?;
    reject_secondary_worker_deploy(cfg, client, registration, &args.app_name).await?;
    // Phala cannot reuse a CVM name; detect collisions before paying for an image build.
    preflight_cvm_name(phala, &args.app_name)?;
    // Only first-worker registration accepts terms, before any provider key is read.
    if *registration == WorkerRegistration::First {
        ensure_terms_accepted(cfg, args)?;
    }
    let keys = cfg.provider_keys.as_ref().filter(|keys| keys.any_set()).ok_or_else(|| {
        anyhow::anyhow!(
            "no provider keys; run `gmcli set-api-keys \
             --anthropic <key>` (and/or --openai / --google / --chutes / --zai / --moonshot / --deepinfra / --kubetee / --engy / --moonmath, \
             or configure --anthropic-upstream bedrock / --openai-upstream azure) first"
        )
    })?;
    // Charset first: its errors name the variable and never echo the value.
    gm_miner_cli::deploy::check_provider_env_values(keys)?;
    keys.validate_upstreams()?;
    Ok(keys)
}

struct WorkerRecordInput<'a> {
    keys: &'a gm_miner_cli::config::ProviderKeys,
    slot_capable: bool,
    backends: std::collections::BTreeMap<String, String>,
}

fn prepare_worker_record(
    cfg: &Config,
    args: &DeployArgs,
    registration: &WorkerRegistration,
    input: WorkerRecordInput<'_>,
) -> Result<WorkerRecord> {
    let is_first = *registration == WorkerRegistration::First;
    let (node_secret, freshly_generated) =
        node_secret::for_worker(cfg.active_network_entry(), &args.app_name, is_first)?;
    let provider_slots = if input.slot_capable {
        slots::provider_slots_for_keys(input.keys, &node_secret)?
    } else {
        slots::reject_multikey_for_legacy_image(input.keys)?;
        std::collections::BTreeMap::new()
    };
    let record = WorkerRecord {
        worker_id: existing_worker_id_for(cfg, &args.app_name),
        app_id: String::new(),
        app_name: args.app_name.clone(),
        node_secret,
        backends: Some(input.backends),
        provider_slots: (!provider_slots.is_empty()).then_some(provider_slots),
        provisional_secondary: !is_first,
    };
    if freshly_generated {
        println!(
            "Generated a fresh node secret for worker '{}'.",
            args.app_name
        );
        // The running CVM must never depend on a secret lost by a later failed registry call.
        persist_worker_record(cfg.active_network(), record.clone())?;
    }
    Ok(record)
}

/// Print the deploy result and, for a first deploy, the next-step hint.
fn print_deploy_summary(worker_id: &str, app_id: &str, registration: &WorkerRegistration) {
    println!("  worker_id : {worker_id}");
    println!("  app_id    : {app_id}");
    if *registration == WorkerRegistration::First {
        println!("\nNext: gmcli declare-products --discount-pct <pct>  (then `gmcli status`)");
    }
}

/// Run the one-time terms-acceptance gate and persist a fresh acceptance.
///
/// A current acceptance already on record returns immediately. Otherwise the
/// operator accepts (interactively, or non-interactively via `--accept-terms`
/// / `GMCLI_ACCEPT_TERMS`) and the acceptance is written to the local config
/// so later deploys do not re-prompt. The registry-side record is sent
/// separately on the first-worker registration body.
fn ensure_terms_accepted(cfg: &Config, args: &DeployArgs) -> Result<()> {
    let stored = cfg.accepted_terms.as_ref().map(|a| a.version.as_str());
    match terms::gate(stored, args.accept_terms)? {
        terms::Gate::AlreadyAccepted => Ok(()),
        terms::Gate::AcceptedNow => persist_accepted_terms(),
    }
}

/// Register a freshly-deployed worker and return its registry `worker_id`.
///
/// `First` creates the hotkey identity + worker #1 via `/miners/register`;
/// `Add` looks up the caller's hotkey (`GET /miners/me`) and attaches the
/// worker via `POST /miners/{hotkey}/workers`.
async fn register_worker(
    client: &mut RegistryClient,
    registration: &WorkerRegistration,
    args: &WorkerImageArgs<'_>,
) -> Result<String> {
    match registration {
        WorkerRegistration::First => post_register_image(client, args).await,
        WorkerRegistration::Add { hotkey } => post_add_worker(client, hotkey, args).await,
    }
}

async fn register_worker_and_resolve_admission_baseline(
    client: &mut RegistryClient,
    registration: &WorkerRegistration,
    args: &WorkerImageArgs<'_>,
    worker_id: &mut String,
    pre_registration_snapshot: Option<&std::collections::HashMap<String, Option<String>>>,
) -> Result<AdmissionBaseline> {
    *worker_id = register_worker(client, registration, args).await?;
    Ok(admission_baseline_for_registered_worker(
        pre_registration_snapshot,
        worker_id,
    ))
}

/// Fetch the calling miner's hotkey from `GET /miners/me`.
pub(crate) async fn fetch_hotkey(client: &mut RegistryClient) -> Result<String> {
    let resp = client.get(gm_miner_cli::client::ME_PATH).await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "could not determine your hotkey from {} ({status}): {body}; \
             run `gmcli deploy` first to register your hotkey",
            gm_miner_cli::client::ME_PATH
        );
    }
    let miner: MinerStatus = resp.json().await.context("parse /miners/me response")?;
    Ok(miner.hotkey)
}

/// `gmcli register-image` — re-register an already-deployed worker's
/// image with the registry without a full redeploy.
///
/// Reuses the per-worker node secret persisted under the matching
/// `app_id`, auto-discovers the deployed compose/os-image hashes and the
/// public endpoint via `phala cvms get <app-id> --json`, re-registers
/// worker #1 (`POST /miners/register`), then refreshes the worker record
/// with the returned `worker_id`.
pub(crate) async fn cmd_register_image_subcommand(cfg: Config, app_id: &str) -> Result<()> {
    #[cfg(hippius_preview)]
    if let Some(entry) = cfg.active_network_entry() {
        entry.check_phala_handle(app_id)?;
    }
    // Only the oldest live worker can use /miners/register; otherwise recovery
    // would overwrite another worker's endpoint and secret. Resolve its role
    // from the registry and reuse the tracked CVM's secret and name.
    let network = cfg.active_network().to_owned();
    // Scope the same Phala key deploy would use (env or saved config key) onto
    // register-image's `phala cvms get`, so a recovery run works off the key
    // the deploy prompt persisted — not only a separate CLI login / env var.
    let phala_key = gm_miner_cli::phala::stored_key(cfg.phala_api_key.as_deref());
    let mut client = RegistryClient::new(cfg.clone());
    let RegisterImageContext {
        node_secret,
        existing_app_name,
        backends: register_backends,
        provider_slots,
        cloud_fence_required,
    } = register_image_context(&cfg, &mut client, app_id).await?;

    if cloud_fence_required {
        require_registry_model_echo_capability(&mut client, "recovery").await?;
    }

    // Recovery must not block on an interactive dependency-install prompt.
    check_dependency_presence(&PHALA)?;

    let out = registered_cvm_detail(app_id, phala_key.as_deref())?;

    let hashes = parse_phala_cvm_detail(out.status.success(), &out.stdout)
        .context("read deployed worker hashes from phala cvms get")?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no measured hashes for CVM '{app_id}' \
                 (compose_hash/os_image_hash not present in \
                 `phala cvms get {app_id} --json`); \
                 deploy first with `gmcli deploy`"
            )
        })?;

    // Register the TLS-passthrough endpoint so callers receive the TEE's certificate.
    let endpoint = parse_phala_cvm_endpoint(out.status.success(), &out.stdout)
        .context("read deployed worker endpoint from phala cvms get")?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no public endpoint for CVM '{app_id}' \
                 ({PHALA_ENDPOINT_FIELD} not present in \
                 `phala cvms get {app_id} --json`); \
                 the CVM may not have finished provisioning its gateway endpoint"
            )
        })?;
    let endpoint = to_ratls_passthrough_endpoint(&endpoint)
        .context("derive the RA-TLS passthrough endpoint for registration")?;

    // The registry requires bare lowercase hex hashes.
    let compose_hash = normalize_hash(&hashes.compose_sha256);
    let os_image_hash = normalize_hash(&hashes.os_image_hash);
    let worker_id = post_register_image(
        &mut client,
        &WorkerImageArgs {
            compose_hash: &compose_hash,
            os_image_hash: &os_image_hash,
            endpoint: &endpoint,
            node_secret: node_secret.as_deref(),
            // Reuse deployment-time provenance; current global config may describe another worker.
            backends: register_backends.as_ref(),
            provider_slots: provider_slots.as_ref(),
            // A register-image resync re-asserts the image, not the terms; the
            // registry keeps whatever acceptance the first deploy recorded.
            accepted_terms_version: None,
        },
    )
    .await?;

    // Preserve the original deploy name so later saves update this record in place.
    let cvm_name = parse_phala_cvm_name(out.status.success(), &out.stdout)
        .context("read deployed worker name from phala cvms get")?;
    let app_name = existing_app_name
        .or(cvm_name)
        .unwrap_or_else(|| app_id.to_owned());
    if let Some(secret) = node_secret {
        persist_worker_record(
            &network,
            WorkerRecord {
                worker_id: worker_id.clone(),
                app_id: app_id.to_owned(),
                app_name,
                node_secret: secret,
                backends: register_backends,
                provider_slots: provider_slots.clone(),
                provisional_secondary: false,
            },
        )?;
    }

    println!("  worker_id : {worker_id}");
    Ok(())
}

fn registered_cvm_detail(app_id: &str, phala_key: Option<&str>) -> Result<std::process::Output> {
    let mut command = gm_miner_cli::deploy::phala_command(phala_key)?;
    command.args(["cvms", "get", app_id, "--json"]);
    let out = gm_miner_cli::deploy::phala_output(&mut command, "run phala cvms get")?;
    if !out.status.success() {
        bail!(
            "phala cvms get {app_id} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out)
}

/// The backends `register-image` re-sends for a CVM: the recorded map for a
/// tracked worker, else the current config's map. `None` (omitted) for a
/// record written before the per-provider map. With no record, a direct-only
/// config is not enough to rewrite registry provenance, so the registry keeps
/// its authoritative stored value rather than the CLI re-asserting a lossy
/// guess that could narrow a mixed worker.
fn register_image_backends(
    record: Option<&WorkerRecord>,
    cfg: &Config,
) -> Option<std::collections::BTreeMap<String, String>> {
    if let Some(record) = record {
        record.backends.clone()
    } else {
        let backends = cfg.provider_keys.as_ref()?.worker_backends();
        (!backends.is_empty()).then_some(backends)
    }
}

struct RegisterImageContext {
    node_secret: Option<String>,
    existing_app_name: Option<String>,
    backends: Option<std::collections::BTreeMap<String, String>>,
    provider_slots: Option<std::collections::BTreeMap<String, Vec<String>>>,
    cloud_fence_required: bool,
}

/// Resolve what `register-image` re-sends for the CVM `app_id`, rejecting a
/// secondary worker.
///
/// Secondary is decided against the registry's live worker list, exactly as
/// `deploy`'s guard is (see [`reject_secondary_worker_deploy`]): a local
/// record's position says nothing once a sibling has been deregistered.
async fn register_image_context(
    cfg: &Config,
    client: &mut RegistryClient,
    app_id: &str,
) -> Result<RegisterImageContext> {
    let entry = cfg.active_network_entry();
    let tracked = entry.and_then(|n| n.worker_by_app_id(app_id));
    let live = match tracked {
        Some(tracked) if !tracked.worker_id.is_empty() => fetch_live_workers(client).await?,
        _ => Vec::new(),
    };
    if let Some(tracked) = tracked.filter(|tracked| is_secondary_live(tracked, &live)) {
        // A provisional secondary has no worker_id yet; point `worker remove`
        // at the app_id, which it also accepts, so the command is runnable in
        // every case.
        let remove_handle = if tracked.worker_id.is_empty() {
            app_id
        } else {
            &tracked.worker_id
        };
        bail!(
            "CVM '{app_id}' is a secondary worker (worker '{}'); \
             `register-image` only re-registers worker #1. To replace it, \
             `gmcli worker remove {}` then `gmcli worker add \
             --app-name {}`.",
            tracked.app_name,
            remove_handle,
            tracked.app_name
        );
    }
    // A tracked CVM re-sends its recorded secret. An untracked CVM on a
    // pre-multi-worker config falls back to the legacy network-level secret so
    // a resync still restores what envoy enforces; otherwise the registry
    // leaves its stored secret untouched.
    let node_secret = tracked.map(|w| w.node_secret.clone()).or_else(|| {
        entry
            .and_then(config::NetworkEntry::legacy_node_secret)
            .map(str::to_owned)
    });
    // Re-send the slot ids recorded at deploy time, never a re-derivation
    // from current config: local keys may have changed since this CVM was
    // deployed, and advertising slots the worker does not hold turns every
    // slot-routed request into a 421. An untracked CVM has no record, so it
    // re-registers unslotted until a proper deploy.
    let provider_slots = tracked.and_then(|w| w.provider_slots.clone());
    Ok(RegisterImageContext {
        node_secret,
        existing_app_name: tracked.map(|w| w.app_name.clone()),
        backends: register_image_backends(tracked, cfg),
        provider_slots,
        cloud_fence_required: cloud_fence_required_for_image_recovery(cfg, tracked),
    })
}

/// `gmcli publish-image-version` — compute one compose hash for each
/// non-expiring KMS root on the selected network.
///
/// Each compose hash uses the root's CA public key as `key_provider_id`; all
/// rows use the pinned OS image hash and carry the same release provenance.
/// The command posts each request to `/admin/image-versions` unless `--output`
/// writes the request bodies as JSON.
pub(crate) async fn cmd_publish_image_version(
    cfg: &Config,
    flags: PublishImageVersionFlags,
) -> Result<()> {
    use gm_miner_cli::compose_hash::{render_app_compose, PINNED_OS_IMAGE_HASH};
    use gm_miner_cli::deploy::fetch_approved_kms_roots;
    use gm_miner_cli::image_version::{
        build_admin_request, post_admin_image_version, GitProvenance,
    };

    let admin_key = if flags.output.is_none() {
        Some(
            flags
                .registry_admin_key
                .as_deref()
                .filter(|key| !key.is_empty())
                .context("provide REGISTRY_ADMIN_KEY or use --output")?,
        )
    } else {
        None
    };

    let network = cfg.resolved_network();
    let registry_url = cfg.api_url();
    let mut registry_config = cfg.clone();
    registry_config.api_url_override = Some(registry_url.clone());
    let registry_client = RegistryClient::new(registry_config);
    let kms_roots = fetch_approved_kms_roots(&registry_client).await?;

    println!(
        "Computing {network} ImageVersions for {} offline ...",
        flags.image_ref
    );
    let os_image_hash = PINNED_OS_IMAGE_HASH;

    let provenance = GitProvenance {
        tag: flags.git_tag.clone(),
        commit: flags.git_commit.clone(),
        repo: Some(flags.git_repo.clone()),
    };
    let mut requests = Vec::with_capacity(kms_roots.len());
    for kms_root in kms_roots {
        let app_compose =
            render_app_compose(&flags.image_ref, network, kms_root.key_provider_id()?)?;
        let body = build_admin_request(
            &app_compose,
            os_image_hash,
            &flags.image_ref,
            network,
            &provenance,
        );

        println!("  KMS contract: {}", kms_root.contract_id()?);
        println!("  compose_hash  : {}", body.compose_hash);
        println!("  os_image_hash : {}", body.os_image_hash);
        requests.push(body);
    }

    if let Some(output) = flags.output {
        let json = serde_json::to_vec_pretty(&requests)
            .context("serialize ImageVersion request bodies")?;
        std::fs::write(&output, json).with_context(|| {
            format!("write ImageVersion request bodies to {}", output.display())
        })?;
        println!(
            "Wrote {} ImageVersion request bodies to {}",
            requests.len(),
            output.display()
        );
        return Ok(());
    }

    let admin_key = admin_key.context("registry admin key is required to publish")?;
    for body in &requests {
        println!(
            "Publishing to {registry_url}{} ...",
            gm_miner_cli::image_version::ADMIN_IMAGE_VERSIONS_PATH
        );
        let action = post_admin_image_version(&registry_url, admin_key, body).await?;
        println!(
            "  {action}: compose_hash={} os_image_hash={}",
            body.compose_hash, body.os_image_hash
        );
    }
    Ok(())
}

/// Fields the registry needs to register or attach a worker.
struct WorkerImageArgs<'a> {
    compose_hash: &'a str,
    os_image_hash: &'a str,
    /// The worker's public envoy endpoint. The registry requires this.
    endpoint: &'a str,
    /// The worker's `x-gm-node-key` secret, or `None` to omit it so the
    /// registry leaves any stored value untouched (a `register-image` for
    /// a worker whose secret the CLI does not track locally).
    node_secret: Option<&'a str>,
    /// Per-provider cloud backends (`provider -> adapter`) derived from the
    /// configured upstream selectors. `None` omits the field so the registry
    /// keeps its stored value (a `register-image` resync of an untracked
    /// direct worker); `deploy` always sends the map, even `{}`.
    backends: Option<&'a std::collections::BTreeMap<String, String>>,
    /// Direct-upstream provider slot ids advertised to the registry.
    provider_slots: Option<&'a std::collections::BTreeMap<String, Vec<String>>>,
    /// The gm-miner-terms version the operator accepted, sent on the
    /// first-worker registration so the registry records it on the miner row.
    /// `None` omits the field — the registry leaves any stored value untouched
    /// (a `worker add` or a `register-image` resync that does not re-accept).
    accepted_terms_version: Option<&'a str>,
}

/// POST verified compose + OS image hashes to `/miners/register` (worker #1)
/// and return the registry's `worker_id`.
async fn post_register_image(
    client: &mut RegistryClient,
    args: &WorkerImageArgs<'_>,
) -> Result<String> {
    // The registry requires both `endpoint` and `attestation_endpoint` as
    // non-empty strings. `attestation_endpoint` is reserved for future
    // attested-channel work and not yet consumed by the registry, so the
    // envoy endpoint is sent as a placeholder for both.
    let mut body = serde_json::to_value(WorkerCreateRequest {
        endpoint: args.endpoint,
        // `attestation_endpoint` is reserved for future attested-channel
        // work; send the envoy endpoint as a placeholder, matching worker add.
        attestation_endpoint: args.endpoint,
        compose_hash: args.compose_hash,
        os_image_hash: args.os_image_hash,
        node_secret: args.node_secret,
        backends: args.backends,
        provider_slots: args.provider_slots,
    })
    .context("serialize register body")?;
    // The accepted terms version is recorded on the miner row keyed to
    // hotkey. `None` (a register-image resync) leaves any stored value unchanged.
    if let Some(version) = args.accepted_terms_version {
        body["accepted_terms_version"] = serde_json::Value::String(version.to_owned());
    }

    let resp = client
        .post("/miners/register", &body)
        .await
        .context("POST /miners/register")?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(status_error("register", status, &body));
    }

    let json: serde_json::Value = resp.json().await.context("parse register response")?;

    let worker_id = json
        .get("worker_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("register response missing worker_id: {json}"))?
        .to_owned();

    println!("Worker registered.");
    if let Some(s) = json.get("status").and_then(|v| v.as_str()) {
        println!("  status    : {s}");
    }
    println!("  compose   : {}", args.compose_hash);
    println!("  os image  : {}", args.os_image_hash);
    println!("  endpoint  : {}", args.endpoint);
    Ok(worker_id)
}

/// POST a worker to `POST /miners/{hotkey}/workers` and return its
/// registry `worker_id`. Used by `gmcli worker add`.
async fn post_add_worker(
    client: &mut RegistryClient,
    hotkey: &str,
    args: &WorkerImageArgs<'_>,
) -> Result<String> {
    let body = serde_json::to_value(WorkerCreateRequest {
        endpoint: args.endpoint,
        // `attestation_endpoint` is reserved for future attested-channel
        // work; send the envoy endpoint as a placeholder, matching the
        // first-worker registration.
        attestation_endpoint: args.endpoint,
        compose_hash: args.compose_hash,
        os_image_hash: args.os_image_hash,
        node_secret: args.node_secret,
        backends: args.backends,
        provider_slots: args.provider_slots,
    })
    .context("serialize worker-add body")?;

    let path = format!("/miners/{hotkey}/workers");
    let resp = client
        .post(&path, &body)
        .await
        .with_context(|| format!("POST {path}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(status_error("worker add", status, &body));
    }

    let json: serde_json::Value = resp.json().await.context("parse worker-add response")?;

    let created: WorkerCreateResponse =
        serde_json::from_value(json).context("parse worker-add response shape")?;

    println!("Worker added.");
    println!("  status    : {}", created.status);
    println!("  hotkey    : {}", created.miner_hotkey);
    println!("  compose   : {}", args.compose_hash);
    println!("  os image  : {}", args.os_image_hash);
    println!("  endpoint  : {}", args.endpoint);
    Ok(created.worker_id)
}

#[cfg(hippius_preview)]
fn worker_table_lines(workers: &[WorkerEntry]) -> Vec<String> {
    let mut rows = Vec::with_capacity(workers.len());
    for w in workers {
        let host = reqwest::Url::parse(&w.endpoint).ok();
        let cloud = if host
            .as_ref()
            .and_then(reqwest::Url::host_str)
            .and_then(|host| host.split_once('.'))
            .and_then(|(label, _)| label.strip_suffix("-8080s"))
            .is_some_and(|id| gm_miner_cli::workers::endpoint_serves_cvm(&w.endpoint, id))
        {
            "Phala / Intel TDX"
        } else {
            "unknown"
        };
        rows.push(vec![
            escape_controls(&w.worker_id),
            cloud.to_owned(),
            escape_controls(&w.status),
            escape_controls(w.last_attestation_at.as_deref().unwrap_or("never")),
            escape_controls(&w.endpoint),
        ]);
    }
    table::render(
        &[
            "WORKER_ID",
            "CLOUD / HARDWARE",
            "STATUS",
            "LAST ATTESTATION",
            "ENDPOINT",
        ],
        &rows,
    )
}

/// A missing roster cannot establish that a local worker is stale.
pub(super) async fn confirmed_worker_list(
    client: &mut RegistryClient,
    hotkey: &str,
) -> Result<WorkerListResponse> {
    let fetched = fetch_worker_list(client, hotkey).await?;
    let Some(list) = fetched.workers else {
        bail!("worker list failed ({}): {}", fetched.status, fetched.body);
    };
    Ok(list)
}

/// `gmcli worker list` — pretty-print the hotkey's live workers.
pub(crate) async fn cmd_worker_list(client: &mut RegistryClient) -> Result<()> {
    let hotkey = fetch_hotkey(client).await?;
    let list = confirmed_worker_list(client, &hotkey).await?;
    if list.workers.is_empty() {
        println!("No workers attached to {hotkey}.");
        return Ok(());
    }

    #[cfg(not(hippius_preview))]
    {
        println!(
            "{:<28} {:<14} {:<24} ENDPOINT",
            "WORKER_ID", "STATUS", "LAST ATTESTATION"
        );
        println!("{}", "-".repeat(110));
        for w in &list.workers {
            println!(
                "{:<28} {:<14} {:<24} {}",
                w.worker_id,
                w.status,
                w.last_attestation_at.as_deref().unwrap_or("never"),
                w.endpoint,
            );
        }
    }
    #[cfg(hippius_preview)]
    for line in worker_table_lines(&list.workers) {
        println!("{line}");
    }
    println!("\n{} worker(s) total.", list.workers.len());

    print_worker_details(&client.config.api_url(), &list).await;
    Ok(())
}

async fn print_worker_details(api_url: &str, list: &WorkerListResponse) {
    // A display aid: the list is still worth printing when the roster is not.
    let versions = match fetch_all_versions(api_url).await {
        Ok(versions) => Some(versions),
        Err(err) => {
            eprintln!("warning: could not look up image versions: {err:#}");
            None
        }
    };
    let now = Utc::now();
    for w in &list.workers {
        for line in worker_detail_lines(w, versions.as_deref(), list.consecutive_ok_required, now) {
            println!("{line}");
        }
    }
}

/// What `worker remove` does with the worker's Phala CVM.
pub(crate) enum CvmTeardown {
    /// `--keep-cvm`: leave the CVM running and print the delete command.
    Keep,
    /// Delete the CVM with `phala cvms delete`, scoping this key onto the
    /// subprocess (`None` uses the `phala` CLI login session).
    Delete { phala_api_key: Option<String> },
}

struct FetchedWorkerList {
    status: reqwest::StatusCode,
    body: String,
    workers: Option<WorkerListResponse>,
}

async fn fetch_worker_list(client: &mut RegistryClient, hotkey: &str) -> Result<FetchedWorkerList> {
    let path = format!("/miners/{hotkey}/workers");
    let response = client
        .get(&path)
        .await
        .with_context(|| format!("GET {path}"))?;
    let status = response.status();
    let (body, workers) = if status.is_success() {
        (
            String::new(),
            Some(
                response
                    .json()
                    .await
                    .context("parse worker list response")?,
            ),
        )
    } else {
        (response.text().await.unwrap_or_default(), None)
    };
    Ok(FetchedWorkerList {
        status,
        body,
        workers,
    })
}

/// `gmcli worker remove <id>` — deregister a worker, drop its local record,
/// then delete its Phala CVM (unless `--keep-cvm`).
///
/// `id` is the registry `worker_id` for a registered worker. It also accepts
/// the local `app_id` or `app_name` of a *provisional* record — a deploy that
/// launched a CVM but never registered, which has no `worker_id` to pass. A
/// provisional record is only local state, so it is dropped without a registry
/// DELETE; this clears the dead-end that otherwise blocks re-running `worker
/// add` for that name.
///
/// When the CVM will be deleted, [`preflight_cvm_delete`] first checks for the
/// `phala` CLI and a Phala credential, so a missing one fails before anything
/// changes. The CVM is touched only after the registry DELETE succeeds. A CVM
/// that cannot be deleted (or whose `app_id` is not tracked) is an error after
/// deregistration has been recorded, so the command exits non-zero with the
/// `phala cvms delete` to run.
///
/// A DELETE 404 for a worker absent from the list fetched before it drops only
/// the local record and keeps the CVM.
pub(crate) async fn cmd_worker_remove(cfg: Config, id: &str, cvm: CvmTeardown) -> Result<()> {
    #[cfg(hippius_preview)]
    if let Some(entry) = cfg.active_network_entry() {
        entry.check_phala_handle(id)?;
    }
    let tracked = cfg.active_network_entry().and_then(|n| {
        n.worker_by_id(id)
            .or_else(|| n.worker_by_app_id(id))
            .or_else(|| n.worker_by_app_name(id))
    });

    let tracked_app_id = tracked.and_then(|w| non_empty_app_id(&w.app_id));
    if let (CvmTeardown::Delete { phala_api_key }, Some(app_id)) = (&cvm, tracked_app_id) {
        preflight_cvm_delete(app_id, phala_api_key.as_deref())?;
    }

    if tracked.is_some_and(|w| w.worker_id.is_empty()) {
        let Some(record) = remove_provisional_worker(cfg.active_network(), id)? else {
            bail!(
                "worker record '{id}' changed during removal; its CVM was NOT deleted. \
                 Check `gmcli worker list` and retry removal."
            );
        };
        println!(
            "Dropped the unregistered worker record for '{}'.",
            record.app_name
        );
        let done = format!("the record for '{}' is dropped", record.app_name);
        let app_id = non_empty_app_id(&record.app_id);
        return tear_down_cvm(&cvm, app_id, &record.app_name, &done, KEEP_CVM_FLAG);
    }

    let app_id = tracked_app_id.map(str::to_owned);
    let worker_id = tracked.map_or_else(|| id.to_owned(), |w| w.worker_id.clone());
    remove_registered_worker(cfg, &worker_id, app_id.as_deref(), &cvm).await
}

async fn remove_registered_worker(
    cfg: Config,
    worker_id: &str,
    app_id: Option<&str>,
    cvm: &CvmTeardown,
) -> Result<()> {
    let network = cfg.active_network().to_owned();
    let mut client = RegistryClient::new(cfg);
    let hotkey = fetch_hotkey(&mut client).await?;
    let worker_list =
        fetch_worker_list_for_removal(&mut client, &hotkey, worker_id, app_id).await?;
    let deregistration =
        delete_registered_worker(&mut client, &hotkey, worker_id, worker_list.as_ref()).await?;

    // Drop the local record so `worker list`/re-deploy don't reference a
    // deregistered worker. Locked so a concurrent deploy save can't resurrect it.
    let dropped = config::with_config_lock(|| {
        let mut cfg = config::load().context("load gmcli config")?;
        cfg.active_network = Some(network);
        let dropped = cfg.active_entry_mut().remove_worker_by_id(worker_id);
        config::save(&cfg).context("persist worker removal to gmcli config")?;
        Ok(dropped.is_some())
    });

    // The 404 may come from a login other than the one that registered the
    // worker, so the CVM is never deleted on that path.
    let (cvm, keep_reason, done) = match deregistration {
        Deregistration::Deleted => {
            println!("Worker {worker_id} deregistered from the registry.");
            (
                cvm,
                KEEP_CVM_FLAG,
                format!("worker {worker_id} is deregistered"),
            )
        }
        Deregistration::NotRegistered => {
            println!("The registry does not list worker {worker_id} under hotkey {hotkey}.");
            (
                &CvmTeardown::Keep,
                "the registry returned 404",
                format!("worker {worker_id} is not registered"),
            )
        }
    };
    finish_worker_removal(dropped, cvm, app_id, &done, keep_reason)
}

fn finish_worker_removal(
    dropped: Result<bool>,
    cvm: &CvmTeardown,
    app_id: Option<&str>,
    done: &str,
    keep_reason: &str,
) -> Result<()> {
    match dropped {
        Ok(dropped) => {
            if dropped {
                println!("Dropped its local worker record.");
            }
            tear_down_cvm(cvm, app_id, "<app_id>", done, keep_reason)
        }
        // Honor the selected CVM action even if saving failed, then report both outcomes.
        Err(persist_err) => {
            let stale = format!(
                "its local record could not be dropped and stays in gmcli config: {persist_err:#}"
            );
            match tear_down_cvm(cvm, app_id, "<app_id>", done, keep_reason) {
                Ok(()) => bail!("{done}, but {stale}"),
                Err(teardown_err) => bail!("{teardown_err:#}\n  also, {stale}"),
            }
        }
    }
}

async fn fetch_worker_list_for_removal(
    client: &mut RegistryClient,
    hotkey: &str,
    worker_id: &str,
    app_id: Option<&str>,
) -> Result<Option<FetchedWorkerList>> {
    let fetched = match fetch_worker_list(client, hotkey).await {
        Ok(fetched) => Some(fetched),
        Err(error) => {
            if let Some(app_id) = app_id {
                bail!(
                    "could not read your registered workers to confirm worker {worker_id} still runs \
                     on CVM {app_id}; nothing was deregistered or deleted. Retry shortly.\n  {error:#}"
                );
            }
            None
        }
    };
    if let (Some(app_id), Some(list)) = (app_id, fetched.as_ref()) {
        ensure_registered_worker_runs_on(list, worker_id, app_id)?;
    }
    Ok(fetched)
}

/// Refuse to remove `worker_id` when the registry now serves it from a CVM
/// other than `app_id`, the one gmcli tracked for it.
///
/// The local `worker_id → app_id` pairing goes stale whenever the registry's
/// row moves to another CVM without this config hearing about it (a redeploy
/// from another machine, `register-image --app-id`, a failed record save).
/// Acting on the stale pairing would deregister the worker that is serving
/// now and delete the idle CVM, leaving the serving CVM running unregistered.
/// A worker the registry no longer lists has nothing to compare and is left
/// to the DELETE.
fn ensure_registered_worker_runs_on(
    fetched: &FetchedWorkerList,
    worker_id: &str,
    app_id: &str,
) -> Result<()> {
    if fetched.status == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    let Some(list) = fetched.workers.as_ref() else {
        bail!(
            "could not read your registered workers ({}) to confirm worker {worker_id} \
             still runs on CVM {app_id}; nothing was deregistered or deleted. Retry shortly.",
            fetched.status
        );
    };
    let Some(entry) = list.workers.iter().find(|w| w.worker_id == worker_id) else {
        return Ok(());
    };
    if gm_miner_cli::workers::endpoint_serves_cvm(&entry.endpoint, app_id) {
        return Ok(());
    }
    bail!(
        "{}\n  Nothing was deregistered or deleted: removing it now would take down the \
         worker serving that endpoint and delete a different CVM. Run `gmcli worker list` to \
         compare. If CVM {app_id} is no longer in use, delete it directly with \
         `phala cvms delete {app_id}`.",
        gm_miner_cli::workers::endpoint_mismatch(worker_id, &entry.endpoint, app_id)
    )
}

fn worker_is_absent_from_list(fetched: Option<&FetchedWorkerList>, worker_id: &str) -> bool {
    fetched
        .and_then(|fetched| fetched.workers.as_ref())
        .is_some_and(|list| !list.workers.iter().any(|w| w.worker_id == worker_id))
}

enum Deregistration {
    Deleted,
    NotRegistered,
}

async fn delete_registered_worker(
    client: &mut RegistryClient,
    hotkey: &str,
    worker_id: &str,
    fetched: Option<&FetchedWorkerList>,
) -> Result<Deregistration> {
    let path = format!("/miners/{hotkey}/workers/{worker_id}");
    let response = client
        .delete(&path)
        .await
        .with_context(|| format!("DELETE {path}"))?;
    let status = response.status();
    if status.is_success() {
        return Ok(Deregistration::Deleted);
    }
    let body = response.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::NOT_FOUND && worker_is_absent_from_list(fetched, worker_id) {
        return Ok(Deregistration::NotRegistered);
    }
    bail!("worker remove failed ({status}): {body}");
}

/// Fail before anything changes when the CVM delete could not run: no `phala`
/// CLI, or a credential Phala does not accept (`phala whoami` with the
/// resolved key, or the CLI login session when there is none).
fn preflight_cvm_delete(app_id: &str, phala_api_key: Option<&str>) -> Result<()> {
    let skip = "Nothing was changed. Pass --keep-cvm to remove the worker without \
                deleting its CVM.";
    check_dependency_presence(&PHALA)
        .with_context(|| format!("cannot delete Phala CVM {app_id}. {skip}"))?;
    let source = if phala_api_key.is_some() {
        "the resolved Phala API key"
    } else {
        "the `phala` CLI login session (no API key configured)"
    };
    gm_miner_cli::phala::check_credential(phala_api_key).with_context(|| {
        format!(
            "cannot delete Phala CVM {app_id}: Phala Cloud did not accept {source}.\n  \
             pass a valid --phala-api-key <key>, set PHALA_API_KEY, or run `phala login`.\n  \
             {skip}"
        )
    })
}

fn non_empty_app_id(app_id: &str) -> Option<&str> {
    Some(app_id).filter(|id| !id.trim().is_empty())
}

/// Delete (or, with `--keep-cvm`, keep) the worker's CVM. `done` names what
/// already succeeded, so a failure says exactly what did and did not happen.
/// `fallback_id` is what to tell the operator to delete when no `app_id` is
/// tracked: `<app_id>`, or a provisional record's CVM name (`phala cvms
/// delete` accepts either).
const KEEP_CVM_FLAG: &str = "--keep-cvm";

fn tear_down_cvm(
    cvm: &CvmTeardown,
    app_id: Option<&str>,
    fallback_id: &str,
    done: &str,
    keep_reason: &str,
) -> Result<()> {
    let (phala_api_key, app_id) = match (cvm, app_id) {
        (CvmTeardown::Keep, Some(app_id)) => {
            println!(
                "Kept its Phala CVM ({keep_reason}). Delete it when ready:\n  \
                 phala cvms delete {app_id}"
            );
            return Ok(());
        }
        (CvmTeardown::Keep, None) => {
            println!(
                "No CVM deleted ({keep_reason}). Its app_id is not tracked locally, so gmcli \
                 cannot tell which CVM it ran on; if `phala cvms list` shows one, delete \
                 it:\n  phala cvms delete {fallback_id}"
            );
            return Ok(());
        }
        (CvmTeardown::Delete { .. }, None) => bail!(
            "{done}, but its Phala CVM was NOT deleted: its app_id is not tracked locally.\n  \
             find it with `phala cvms list`, then delete it:\n  \
             phala cvms delete {fallback_id}"
        ),
        (CvmTeardown::Delete { phala_api_key }, Some(app_id)) => (phala_api_key.as_deref(), app_id),
    };
    match delete_phala_cvm(app_id, phala_api_key) {
        Ok(CvmDeletion::Deleted) => println!("Deleted Phala CVM {app_id}."),
        Ok(CvmDeletion::NotFound) => println!(
            "Phala CVM {app_id} is already gone: Phala Cloud has no such CVM in this account. \
             Nothing to delete (if it runs under another Phala account, delete it there)."
        ),
        Err(err) => bail!(
            "{done}, but its Phala CVM {app_id} was NOT deleted: {err:#}\n  \
             delete it yourself:\n  \
             phala cvms delete {app_id}"
        ),
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use super::*;
    use gm_miner_cli::config::{NetworkEntry, ProviderKeys};
    use serde_json::json;
    use std::collections::HashMap;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[cfg(hippius_preview)]
    #[test]
    fn worker_table_aligns_long_status_timestamp_and_endpoint() {
        let endpoint =
            "https://0123456789abcdef0123456789abcdef01234567-8080s.dstack.phala.network";
        let timestamp = "2026-12-11T11:00:00.123456+00:00";
        let workers: Vec<WorkerEntry> = serde_json::from_value(json!([
            {
                "worker_id": "w1",
                "endpoint": "https://other.example",
                "status": "failed_attestation",
            },
            {
                "worker_id": "w2",
                "endpoint": endpoint,
                "status": "active",
                "last_attestation_at": timestamp,
            },
        ]))
        .expect("worker rows");

        let lines = worker_table_lines(&workers);
        assert_eq!(lines.len(), workers.len() + 2);
        let header = &lines[0];
        let last = header.find("LAST ATTESTATION").expect("attestation column");
        let end = header.find("ENDPOINT").expect("endpoint column");
        assert_eq!(lines[2].find("never"), Some(last));
        assert_eq!(lines[3].find(timestamp), Some(last));
        assert_eq!(lines[2].find("https://other.example"), Some(end));
        assert_eq!(lines[3].find(endpoint), Some(end));
        for line in &lines {
            assert_eq!(line.chars().count(), header.chars().count(), "{lines:?}");
        }
        assert_eq!(lines[1], "-".repeat(header.chars().count()));
        assert!(lines[2].contains("unknown") && lines[2].contains("failed_attestation"));
        assert!(lines[3].contains("Phala / Intel TDX") && lines[3].contains("active"));
    }

    #[cfg(hippius_preview)]
    #[test]
    fn worker_table_keeps_registry_controls_on_one_line() {
        let worker: WorkerEntry = serde_json::from_value(json!({
            "worker_id": "w1",
            "endpoint": "https://other.example\nextra",
            "status": "active\t",
        }))
        .expect("worker row");
        let lines = worker_table_lines(&[worker]);
        assert!(lines[2].contains(r"active\t"));
        assert!(lines[2].contains(r"https://other.example\nextra"));
        for line in &lines {
            assert!(!line.chars().any(char::is_control));
            assert_eq!(line.chars().count(), lines[0].chars().count());
        }
    }

    fn cfg_with_keys(keys: ProviderKeys) -> Config {
        Config {
            active_network: Some("testnet".to_owned()),
            provider_keys: Some(keys),
            networks: HashMap::from([("testnet".to_owned(), NetworkEntry::default())]),
            ..Default::default()
        }
    }

    fn registry_cfg(server: &MockServer) -> Config {
        Config {
            active_network: Some("testnet".to_owned()),
            networks: HashMap::from([(
                "testnet".to_owned(),
                NetworkEntry {
                    api_url: Some(server.uri()),
                    tokens: Some(gm_miner_cli::config::TokenEntry {
                        access_token: Some("test-token".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn registration_baseline_uses_registry_returned_id_not_local_record_id() {
        let server = MockServer::start().await;
        let registered_id = "existing-registry-worker";
        Mock::given(method("POST"))
            .and(path("/miners/register"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "worker_id": registered_id,
                "status": "active"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let local_record_id = "local-record-worker";
        let mut worker_id = local_record_id.to_owned();
        let snapshot = HashMap::from([
            (
                registered_id.to_owned(),
                Some("2026-12-11T11:00:00Z".to_owned()),
            ),
            (
                local_record_id.to_owned(),
                Some("2026-12-11T10:00:00Z".to_owned()),
            ),
        ]);
        let mut client = RegistryClient::new(registry_cfg(&server));
        let backends = std::collections::BTreeMap::new();
        let provider_slots = std::collections::BTreeMap::new();
        let baseline = register_worker_and_resolve_admission_baseline(
            &mut client,
            &WorkerRegistration::First,
            &WorkerImageArgs {
                compose_hash: "compose",
                os_image_hash: "os-image",
                endpoint: "https://worker.example",
                node_secret: None,
                backends: Some(&backends),
                provider_slots: Some(&provider_slots),
                accepted_terms_version: Some(terms::CURRENT_TERMS_VERSION),
            },
            &mut worker_id,
            Some(&snapshot),
        )
        .await
        .expect("registration and baseline resolution succeed");

        assert_ne!(local_record_id, registered_id);
        assert_eq!(worker_id, registered_id);
        assert_eq!(
            baseline,
            AdmissionBaseline::Known(Some("2026-12-11T11:00:00Z".to_owned()))
        );
    }

    fn deploy_args() -> DeployArgs {
        DeployArgs {
            app_name: "miner".to_owned(),
            project_dir: std::path::PathBuf::from("."),
            image_tag: "latest".to_owned(),
            instance_type: "small".to_owned(),
            disk_size: "30".to_owned(),
            assume_yes: true,
            accept_terms: true,
            ..super::default_test_deploy_args()
        }
    }

    struct RecordingPhala {
        deploy_calls: std::sync::atomic::AtomicUsize,
    }

    impl PhalaClient for RecordingPhala {
        fn deploy(
            &self,
            _kms_contract_id: &str,
            _compose_yaml: &str,
            _env_vars: &ProviderKeys,
            _node_secret: &str,
            _registry_creds: Option<&gm_miner_cli::deploy::RegistryCredentials>,
            _boot_timeout_secs: u64,
        ) -> Result<gm_miner_cli::deploy::DeployOutcome> {
            self.deploy_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            bail!("reached Phala deployment")
        }

        fn existing_cvm_app_id(&self) -> Result<Option<String>> {
            Ok(None)
        }
    }

    fn bedrock_version_rows(
        image_ref: &str,
        root_a_compose: &str,
        root_b_compose: &str,
        root_b_has_bedrock: bool,
    ) -> serde_json::Value {
        let base_features = ["upstream-model-hop", "upstream-key-slots"];
        let mut root_a_features = base_features.to_vec();
        let mut root_b_features = base_features.to_vec();
        if root_b_has_bedrock {
            root_b_features.push("bedrock-mantle-model-bindings-v1");
        } else {
            root_a_features.push("bedrock-mantle-model-bindings-v1");
        }
        json!({
            "versions": [
                {
                    "git_tag": format!("v{}", env!("CARGO_PKG_VERSION")),
                    "compose_hash": root_a_compose,
                    "os_image_hash": gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH,
                    "image_ref": image_ref,
                    "status": "supported",
                    "created_at": "2026-01-02T00:00:00Z",
                    "features": root_a_features
                },
                {
                    "git_tag": format!("v{}", env!("CARGO_PKG_VERSION")),
                    "compose_hash": root_b_compose,
                    "os_image_hash": gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH,
                    "image_ref": image_ref,
                    "status": "supported",
                    "created_at": "2026-01-01T00:00:00Z",
                    "features": root_b_features
                }
            ]
        })
    }

    async fn mount_bedrock_registry(server: &MockServer, versions: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path("/kms-roots"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roots": [
                    {
                        "ca_pubkey": "ca-root-a",
                        "kms_contract_id": "root-a",
                        "is_default": true,
                        "allowed_until": null
                    },
                    {
                        "ca_pubkey": "ca-root-b",
                        "kms_contract_id": "root-b",
                        "is_default": false,
                        "allowed_until": null
                    }
                ]
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "capabilities": [UPSTREAM_MODEL_ECHO_CAPABILITY]
            })))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/image-versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(versions))
            .expect(1)
            .mount(server)
            .await;
    }

    fn bedrock_deploy_config(server: &MockServer) -> Config {
        let mut cfg = registry_cfg(server);
        cfg.provider_keys = Some(ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_region: Some("us-east-1".to_owned()),
            bedrock_api_key: Some("bedrock-key".to_owned()),
            ..Default::default()
        });
        cfg.active_entry_mut().workers.push(WorkerRecord {
            worker_id: "existing-worker".to_owned(),
            app_id: "existing-app".to_owned(),
            app_name: "miner".to_owned(),
            node_secret: "test-node-secret-1234".to_owned(),
            ..Default::default()
        });
        cfg
    }

    #[test]
    fn root_matched_row_supplies_features_for_the_same_release() {
        let image_ref = "registry.example/gm@sha256:abc";
        let first_root = ImageVersion {
            compose_hash: "first-root-compose".to_owned(),
            git_tag: Some("v0.1.2".to_owned()),
            os_image_hash: gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH.to_owned(),
            status: "supported".to_owned(),
            deprecation_end_epoch: None,
            notes: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            image_ref: Some(image_ref.to_owned()),
            features: vec![
                "upstream-key-slots".to_owned(),
                "bedrock-mantle-model-bindings-v1".to_owned(),
            ],
        };
        let selected_root = ImageVersion {
            compose_hash: "selected-root-compose".to_owned(),
            features: vec!["upstream-model-hop".to_owned()],
            ..first_root.clone()
        };
        let expected_hash = "selected-root-compose";
        let measured = gm_miner_cli::deploy::DstackDeployResult {
            compose_sha256: expected_hash.to_owned(),
            os_image_hash: gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH.to_owned(),
        };

        let versions = [first_root, selected_root];
        let approved = approved_version_for_root(
            &versions,
            expected_hash,
            gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH,
            image_ref,
        )
        .expect("the matching KMS root approval is selected");
        verify_hashes(&measured, approved).expect("measurements match the selected root");

        assert_eq!(approved.compose_hash, "selected-root-compose");
        assert_eq!(approved.git_tag.as_deref(), Some("v0.1.2"));
        assert!(image_is_cloud_binding_capable(&deploy_args(), approved));
        assert!(!image_is_slot_capable(&deploy_args(), approved));
        assert!(!image_is_bedrock_mantle_capable(&deploy_args(), approved));
    }

    #[test]
    fn measured_hash_mismatch_explains_the_managed_script_update() {
        let expected_compose = "f5b22a6b0dda3c25ab7085174aadf45f299f16f938b1552213a6474212897a01";
        let approved = ImageVersion {
            git_tag: Some("v0.6.20".to_owned()),
            compose_hash: expected_compose.to_owned(),
            os_image_hash: gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH.to_owned(),
            status: "supported".to_owned(),
            deprecation_end_epoch: None,
            notes: None,
            created_at: "2026-12-22T00:00:00Z".to_owned(),
            image_ref: Some("ghcr.io/taostat/gm-miner@sha256:release".to_owned()),
            features: Vec::new(),
        };
        let actual = gm_miner_cli::deploy::DstackDeployResult {
            compose_sha256: "unexpected-compose-hash".to_owned(),
            os_image_hash: gm_miner_cli::compose_hash::PINNED_OS_IMAGE_HASH.to_owned(),
        };

        let error = verify_hashes(&actual, &approved)
            .expect_err("an unapproved compose hash must be rejected");
        let message = error.to_string();
        assert!(message.contains(expected_compose), "{message}");
        assert!(
            message.contains("Phala may have changed its managed init scripts"),
            "{message}"
        );
        assert!(message.contains("Update gmcli"), "{message}");
    }

    #[tokio::test]
    async fn image_publication_uses_the_configured_registry_for_each_root() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/kms-roots"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roots": [{
                    "ca_pubkey": "root-ca",
                    "kms_contract_id": "registry-default",
                    "is_default": true,
                    "allowed_until": null
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "capabilities": [UPSTREAM_MODEL_ECHO_CAPABILITY]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/image-versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "action": "inserted"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let cfg = Config {
            active_network: Some("testnet".to_owned()),
            networks: HashMap::from([(
                "testnet".to_owned(),
                NetworkEntry {
                    api_url: Some(server.uri()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        cmd_publish_image_version(
            &cfg,
            PublishImageVersionFlags {
                image_ref: format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64)),
                registry_admin_key: Some("test-admin-key".to_owned()),
                output: None,
                git_tag: Some("v0.1.2".to_owned()),
                git_commit: None,
                git_repo: "taostat/gm-miner".to_owned(),
            },
        )
        .await
        .expect("root discovery and publication use the configured registry");

        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 3);
        assert!(requests
            .iter()
            .any(|request| request.url.path() == "/kms-roots"));
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/capabilities")
                .count(),
            1
        );
        let publications: Vec<_> = requests
            .iter()
            .filter(|request| request.url.path() == "/admin/image-versions")
            .collect();
        assert_eq!(publications.len(), 1);
        let expected_hash = gm_miner_cli::compose_hash::compute_compose_hash(
            &format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64)),
            gm_miner_cli::network::Network::Testnet,
            "root-ca",
        )
        .expect("compose hash computes");
        for publication in publications {
            let body: serde_json::Value =
                serde_json::from_slice(&publication.body).expect("publication body is JSON");
            let app_compose = body["app_compose"].as_str().expect("app_compose is sent");
            assert_eq!(
                body["compose_hash"].as_str(),
                Some(gm_miner_cli::compose_hash::app_compose_hash(app_compose).as_str())
            );
            assert_eq!(body["compose_hash"], expected_hash);
            let parsed: serde_json::Value =
                serde_json::from_str(app_compose).expect("app_compose is JSON");
            assert_eq!(
                parsed.pointer("/requirements/ephemeral_data_disk"),
                Some(&serde_json::Value::Bool(true))
            );
            assert_eq!(
                parsed["init_script"],
                serde_json::json!([gm_miner_cli::compose_hash::PINNED_MANAGED_INIT_SCRIPT])
            );
        }
    }

    #[tokio::test]
    async fn image_publication_output_writes_requests_without_posting() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/kms-roots"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roots": [{
                    "ca_pubkey": "root-ca",
                    "kms_contract_id": "registry-default",
                    "is_default": true,
                    "allowed_until": null
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/image-versions"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let directory = tempfile::tempdir().expect("temporary output directory");
        let output = directory.path().join("requests.json");
        let cfg = Config {
            active_network: Some("testnet".to_owned()),
            networks: HashMap::from([(
                "testnet".to_owned(),
                NetworkEntry {
                    api_url: Some(server.uri()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        cmd_publish_image_version(
            &cfg,
            PublishImageVersionFlags {
                image_ref: format!("ghcr.io/taostat/gm-miner@sha256:{}", "a".repeat(64)),
                registry_admin_key: None,
                output: Some(output.clone()),
                git_tag: Some("v0.1.2-dev".to_owned()),
                git_commit: Some("a".repeat(40)),
                git_repo: "taostat/gm-miner".to_owned(),
            },
        )
        .await
        .expect("request bodies are written without a registry admin key");

        let requests: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output).expect("output file"))
                .expect("request JSON is well formed");
        assert_eq!(requests.as_array().map(Vec::len), Some(1));
        assert_eq!(requests[0]["git_tag"], "v0.1.2-dev");
        assert!(requests[0]["image_ref"].as_str().is_some());
        let app_compose: serde_json::Value = serde_json::from_str(
            requests[0]["app_compose"]
                .as_str()
                .expect("app_compose is present"),
        )
        .expect("app_compose is JSON");
        assert_eq!(
            app_compose["init_script"],
            serde_json::json!([gm_miner_cli::compose_hash::PINNED_MANAGED_INIT_SCRIPT])
        );

        let received = server.received_requests().await.expect("requests");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].url.path(), "/kms-roots");
    }

    #[tokio::test]
    async fn kms_roots_are_fetched_before_the_cvm_creation_flow() {
        struct UnexpectedCvmCreation;

        impl PhalaClient for UnexpectedCvmCreation {
            fn deploy(
                &self,
                _kms_contract_id: &str,
                _compose_yaml: &str,
                _env_vars: &ProviderKeys,
                _node_secret: &str,
                _registry_creds: Option<&gm_miner_cli::deploy::RegistryCredentials>,
                _boot_timeout_secs: u64,
            ) -> Result<gm_miner_cli::deploy::DeployOutcome> {
                bail!("CVM creation must not be reached after a KMS roots lookup failure")
            }

            fn existing_cvm_app_id(&self) -> Result<Option<String>> {
                Ok(None)
            }
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/kms-roots"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let mut cfg = registry_cfg(&server);
        cfg.provider_keys = Some(ProviderKeys {
            anthropic: Some("test-key".to_owned()),
            ..Default::default()
        });
        let mut client = RegistryClient::new(cfg.clone());
        let error = cmd_deploy(
            &cfg,
            &mut client,
            &UnexpectedCvmCreation,
            &deploy_args(),
            &WorkerRegistration::Add {
                hotkey: "5HK".to_owned(),
            },
        )
        .await
        .expect_err("an unsupported KMS roots endpoint must stop deployment");

        assert!(error.to_string().contains("/kms-roots"), "{error:#}");
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(
            requests.len(),
            1,
            "a KMS roots failure must stop before other deploy work: {requests:?}"
        );
        assert_eq!(requests[0].url.path(), "/kms-roots");
    }

    #[test]
    fn bedrock_deploy_capability_uses_the_root_matched_measurement() {
        let approved = ImageVersion {
            git_tag: None,
            compose_hash: "a".repeat(64),
            os_image_hash: "b".repeat(64),
            status: "supported".to_owned(),
            deprecation_end_epoch: None,
            notes: None,
            created_at: "2025-01-01T00:00:00Z".to_owned(),
            image_ref: Some(format!("registry.example/miner@sha256:{}", "c".repeat(64))),
            features: vec!["bedrock-mantle-model-bindings-v0".to_owned()],
        };
        let mut args = deploy_args();
        args.image_ref.clone_from(&approved.image_ref);
        let current = ImageVersion {
            features: vec!["bedrock-mantle-model-bindings-v1".to_owned()],
            ..approved.clone()
        };
        assert!(!image_is_bedrock_mantle_capable(&args, &approved));
        assert!(require_bedrock_policy_image(
            &ProviderKeys {
                anthropic_upstream: Some("bedrock".to_owned()),
                bedrock_api_key: Some("test-key".to_owned()),
                bedrock_region: Some("us-east-1".to_owned()),
                ..ProviderKeys::default()
            },
            &args,
            &approved,
        )
        .is_err());
        assert!(image_is_bedrock_mantle_capable(&args, &current));
        for invalid in [
            ImageVersion {
                status: "blocked".to_owned(),
                ..current.clone()
            },
            ImageVersion {
                compose_hash: String::new(),
                ..current.clone()
            },
            ImageVersion {
                os_image_hash: "invalid".to_owned(),
                ..current.clone()
            },
            ImageVersion {
                image_ref: Some("registry.example/other".to_owned()),
                ..current.clone()
            },
        ] {
            assert!(!image_is_bedrock_mantle_capable(&args, &invalid));
        }
        args.image_repo = Some("local/image".to_owned());
        assert!(image_is_bedrock_mantle_capable(&args, &current));
        args.image_ref = None;
        assert!(!image_is_bedrock_mantle_capable(&args, &current));
    }

    #[test]
    fn bedrock_runtime_requires_its_own_approved_image_feature() {
        let mantle_only = ImageVersion {
            git_tag: None,
            compose_hash: "a".repeat(64),
            os_image_hash: "b".repeat(64),
            status: "supported".to_owned(),
            deprecation_end_epoch: None,
            notes: None,
            created_at: "2025-01-01T00:00:00Z".to_owned(),
            image_ref: Some(format!("registry.example/miner@sha256:{}", "c".repeat(64))),
            features: vec![
                "bedrock-mantle-model-bindings-v1".to_owned(),
                "upstream-model-hop".to_owned(),
                "upstream-key-slots".to_owned(),
            ],
        };
        let runtime = ImageVersion {
            features: vec![
                "bedrock-runtime-bindings-v1".to_owned(),
                "upstream-model-hop".to_owned(),
                "upstream-key-slots".to_owned(),
            ],
            ..mantle_only.clone()
        };
        let mut args = deploy_args();
        args.image_ref.clone_from(&runtime.image_ref);
        let backend = ProviderKeys {
            anthropic_upstream: Some("bedrock".to_owned()),
            bedrock_runtime_access_key_id: Some("AKIAEXAMPLE".to_owned()),
            bedrock_runtime_secret_access_key: Some("testSecret".to_owned()),
            ..ProviderKeys::default()
        };
        backend.validate_upstreams().expect("Runtime-only Messages");
        let mixed = ProviderKeys {
            bedrock_api_key: Some("test-key".to_owned()),
            bedrock_region: Some("us-east-1".to_owned()),
            ..backend.clone()
        };
        assert!(require_bedrock_policy_image(&mixed, &args, &runtime).is_err());

        let error = require_bedrock_policy_image(&backend, &args, &mantle_only)
            .expect_err("Mantle support does not admit Runtime")
            .to_string();
        assert!(error.contains("bedrock-runtime-bindings-v1"), "{error}");
        assert!(image_is_bedrock_runtime_capable(&args, &runtime));
        assert!(require_bedrock_policy_image(&backend, &args, &runtime).is_ok());

        for reference in [
            "registry.example/miner:latest",
            "registry.example/miner@sha256:abc",
        ] {
            let approved_reference = ImageVersion {
                image_ref: Some(reference.to_owned()),
                ..runtime.clone()
            };
            assert!(image_is_bedrock_runtime_capable(
                &deploy_args(),
                &approved_reference
            ));
        }
        let slotless = ImageVersion {
            features: vec![
                "upstream-model-hop".to_owned(),
                "bedrock-runtime-bindings-v1".to_owned(),
            ],
            ..runtime.clone()
        };
        assert!(image_is_cloud_binding_capable(&args, &slotless));
        assert!(!image_is_slot_capable(&args, &slotless));
        assert!(require_bedrock_policy_image(&backend, &args, &slotless).is_err());

        let blocked = ImageVersion {
            status: "blocked".to_owned(),
            ..runtime.clone()
        };
        assert!(!image_is_bedrock_runtime_capable(&args, &blocked));
        assert!(require_bedrock_policy_image(&backend, &args, &blocked).is_err());

        args.image_ref = Some("registry.example/other".to_owned());
        assert!(!image_is_bedrock_runtime_capable(&args, &runtime));
        args.image_repo = Some("local/image".to_owned());
        args.image_ref = None;
        assert!(!image_is_bedrock_runtime_capable(&args, &runtime));
    }

    #[tokio::test]
    async fn deploy_uses_the_selected_root_row_for_bedrock_capability() {
        for (root_b_has_bedrock, expected_message) in [
            (false, "Bedrock Mantle requires a registry-approved image"),
            (true, "reached Phala deployment"),
        ] {
            let server = MockServer::start().await;
            let image_ref = format!("docker.io/library/test@sha256:{}", "a".repeat(64));
            let root_a_compose = gm_miner_cli::compose_hash::compute_compose_hash(
                &image_ref,
                gm_miner_cli::network::Network::Testnet,
                "ca-root-a",
            )
            .expect("root A compose measurement");
            let root_b_compose = gm_miner_cli::compose_hash::compute_compose_hash(
                &image_ref,
                gm_miner_cli::network::Network::Testnet,
                "ca-root-b",
            )
            .expect("root B compose measurement");
            assert_ne!(root_a_compose, root_b_compose);
            mount_bedrock_registry(
                &server,
                bedrock_version_rows(
                    &image_ref,
                    &root_a_compose,
                    &root_b_compose,
                    root_b_has_bedrock,
                ),
            )
            .await;

            let cfg = bedrock_deploy_config(&server);
            let mut client = RegistryClient::new(cfg.clone());
            let mut args = deploy_args();
            args.kms_contract_id = Some("root-b".to_owned());
            let phala = RecordingPhala {
                deploy_calls: std::sync::atomic::AtomicUsize::new(0),
            };

            let error = cmd_deploy(
                &cfg,
                &mut client,
                &phala,
                &args,
                &WorkerRegistration::Add {
                    hotkey: "5HK".to_owned(),
                },
            )
            .await
            .expect_err("deployment stops at the expected stage for this root row");

            assert!(error.to_string().contains(expected_message), "{error:#}");
            assert_eq!(
                phala
                    .deploy_calls
                    .load(std::sync::atomic::Ordering::Relaxed),
                usize::from(root_b_has_bedrock),
                "only the root B row with the Bedrock feature reaches Phala deployment"
            );
        }
    }

    /// A provider key outside its charset stops the deploy in preflight,
    /// before image versions are fetched or anything is built.
    #[tokio::test]
    async fn an_out_of_rule_provider_key_stops_deploy_before_any_build() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/kms-roots"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "roots": [{
                    "ca_pubkey": "ca-root-a",
                    "kms_contract_id": "root-a",
                    "is_default": true,
                    "allowed_until": null
                }]
            })))
            .mount(&server)
            .await;
        let mut cfg = registry_cfg(&server);
        cfg.provider_keys = Some(ProviderKeys {
            anthropic: Some("sk-ant-valid".to_owned()),
            openai: Some("sk-secret value".to_owned()),
            openai_upstream: Some("sk-secret upstream".to_owned()),
            ..Default::default()
        });
        let mut client = RegistryClient::new(cfg.clone());
        let phala = RecordingPhala {
            deploy_calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let error = cmd_deploy(
            &cfg,
            &mut client,
            &phala,
            &deploy_args(),
            &WorkerRegistration::Add {
                hotkey: "5HK".to_owned(),
            },
        )
        .await
        .expect_err("an out-of-rule key stops the deploy");

        let message = format!("{error:#}");
        assert!(
            message.contains("OPENAI_API_KEY") || message.contains("OPENAI_UPSTREAM"),
            "{message}"
        );
        assert!(!message.contains("sk-secret"), "{message}");
        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            requests
                .iter()
                .all(|request| request.url.path() != "/image-versions"),
            "no image version is fetched: {requests:?}"
        );
        assert_eq!(
            phala
                .deploy_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn bedrock_deploy_uses_a_dedicated_approved_image_capability() {
        let mut approved = ImageVersion {
            git_tag: None,
            compose_hash: "a".repeat(64),
            os_image_hash: "b".repeat(64),
            status: "supported".to_owned(),
            deprecation_end_epoch: None,
            notes: None,
            created_at: "2025-01-01T00:00:00Z".to_owned(),
            image_ref: Some(format!("registry.example/miner@sha256:{}", "c".repeat(64))),
            features: vec!["upstream-model-hop".to_owned()],
        };
        assert!(!image_is_bedrock_mantle_capable(&deploy_args(), &approved));

        approved
            .features
            .push("bedrock-mantle-model-bindings-v1".to_owned());
        assert!(image_is_bedrock_mantle_capable(&deploy_args(), &approved));
        for reference in ["", "   "] {
            let empty_image_ref = ImageVersion {
                image_ref: Some(reference.to_owned()),
                ..approved.clone()
            };
            assert!(
                !image_is_bedrock_mantle_capable(&deploy_args(), &empty_image_ref),
                "{reference:?}"
            );
        }

        let mut args = deploy_args();
        args.image_ref.clone_from(&approved.image_ref);
        let explicit_old_image = ImageVersion {
            features: vec!["upstream-model-hop".to_owned()],
            ..approved
        };
        assert!(!image_is_bedrock_mantle_capable(&args, &explicit_old_image));
    }

    #[tokio::test]
    async fn cloud_worker_registration_requires_registry_model_echo_capability() {
        let server = MockServer::start().await;
        let mut client = RegistryClient::new(registry_cfg(&server));
        let backends =
            std::collections::BTreeMap::from([("openai".to_owned(), "azure".to_owned())]);

        let error = require_cloud_registration_capability(&mut client, &backends, "registration")
            .await
            .expect_err("legacy registry must reject cloud worker registration");
        assert!(error.to_string().contains("upstream-model-echo"));
    }

    #[tokio::test]
    async fn cloud_worker_recovery_requires_registry_model_echo_capability() {
        let server = MockServer::start().await;
        let mut client = RegistryClient::new(registry_cfg(&server));
        let backends =
            std::collections::BTreeMap::from([("anthropic".to_owned(), "foundry".to_owned())]);

        let error = require_cloud_registration_capability(&mut client, &backends, "recovery")
            .await
            .expect_err("legacy registry must reject cloud worker recovery");
        assert!(error.to_string().contains("upstream-model-echo"));
    }

    #[tokio::test]
    async fn cloud_worker_recovery_proceeds_after_registry_model_echo_capability() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(gm_miner_cli::client::CAPABILITIES_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "capabilities": [gm_miner_cli::client::UPSTREAM_MODEL_ECHO_CAPABILITY],
            })))
            .mount(&server)
            .await;
        let mut client = RegistryClient::new(registry_cfg(&server));
        let backends =
            std::collections::BTreeMap::from([("anthropic".to_owned(), "foundry".to_owned())]);

        require_cloud_registration_capability(&mut client, &backends, "recovery")
            .await
            .expect("capability-admitted cloud worker recovery");
    }

    #[tokio::test]
    async fn worker_registration_fence_unions_selector_recorded_and_unknown_sources() {
        let server = MockServer::start().await;
        let mut config = registry_cfg(&server);
        config.provider_keys = Some(ProviderKeys {
            openai_upstream: Some("direct".to_owned()),
            ..Default::default()
        });
        config.active_entry_mut().workers.extend([
            WorkerRecord {
                app_name: "recorded-cloud".to_owned(),
                backends: Some(std::collections::BTreeMap::from([(
                    "openai".to_owned(),
                    "azure".to_owned(),
                )])),
                ..Default::default()
            },
            WorkerRecord {
                app_name: "unknown-provenance".to_owned(),
                ..Default::default()
            },
        ]);
        let mut client = RegistryClient::new(config.clone());

        for app_name in ["recorded-cloud", "unknown-provenance"] {
            let error = require_cloud_registration_capability_for_worker(
                &mut client,
                &config,
                app_name,
                &std::collections::BTreeMap::new(),
                "registration",
            )
            .await
            .expect_err("historical cloud or unknown provenance must stay fenced");
            assert!(error.to_string().contains("upstream-model-echo"));
        }

        let error = require_cloud_registration_capability_for_worker(
            &mut client,
            &config,
            "new-cloud",
            &std::collections::BTreeMap::from([("anthropic".to_owned(), "foundry".to_owned())]),
            "registration",
        )
        .await
        .expect_err("current cloud selectors must fence a new worker");
        assert!(error.to_string().contains("upstream-model-echo"));
    }

    #[tokio::test]
    async fn register_image_recovery_fence_does_not_trust_missing_backends() {
        let server = MockServer::start().await;
        let mut config = registry_cfg(&server);
        config.active_entry_mut().workers.extend([
            WorkerRecord {
                app_id: "recorded-cloud".to_owned(),
                backends: Some(std::collections::BTreeMap::from([(
                    "openai".to_owned(),
                    "azure".to_owned(),
                )])),
                ..Default::default()
            },
            WorkerRecord {
                app_id: "known-direct".to_owned(),
                backends: Some(std::collections::BTreeMap::new()),
                ..Default::default()
            },
        ]);
        let mut client = RegistryClient::new(config.clone());

        let cloud = register_image_context(&config, &mut client, "recorded-cloud")
            .await
            .expect("recorded cloud context");
        assert!(cloud.cloud_fence_required);
        let direct = register_image_context(&config, &mut client, "known-direct")
            .await
            .expect("known direct context");
        assert!(!direct.cloud_fence_required);
        let unknown = register_image_context(&config, &mut client, "untracked")
            .await
            .expect("unknown context");
        assert!(unknown.cloud_fence_required);
    }

    #[test]
    fn register_image_backends_use_recorded_backends_over_current_config() {
        let cfg = cfg_with_keys(ProviderKeys {
            openai_upstream: Some("azure".to_owned()),
            azure_openai_api_key: Some("azure-key".to_owned()),
            ..ProviderKeys::default()
        });
        let record = WorkerRecord {
            worker_id: "01J0A".to_owned(),
            app_id: "app_01J0A".to_owned(),
            app_name: "gm-miner-1".to_owned(),
            node_secret: "secret".to_owned(),
            backends: Some(std::collections::BTreeMap::from([(
                "anthropic".to_owned(),
                "bedrock".to_owned(),
            )])),
            ..Default::default()
        };

        let backends = register_image_backends(Some(&record), &cfg);
        assert_eq!(
            backends,
            Some(std::collections::BTreeMap::from([(
                "anthropic".to_owned(),
                "bedrock".to_owned()
            )]))
        );

        let body = serde_json::to_value(WorkerCreateRequest {
            endpoint: "https://app_01J0A-8080s.dstack-prod5.phala.network",
            attestation_endpoint: "https://app_01J0A-8080s.dstack-prod5.phala.network",
            compose_hash: "a".repeat(64).as_str(),
            os_image_hash: "b".repeat(64).as_str(),
            node_secret: Some("secret"),
            backends: backends.as_ref(),
            provider_slots: None,
        })
        .expect("serialize register-image request");
        assert_eq!(body["backends"]["anthropic"], "bedrock");
    }

    #[test]
    fn register_image_backends_fall_back_to_current_config_without_record() {
        let cfg = cfg_with_keys(ProviderKeys {
            anthropic_upstream: Some("foundry".to_owned()),
            azure_foundry_api_key: Some("foundry-key".to_owned()),
            openai_upstream: Some("azure".to_owned()),
            azure_openai_api_key: Some("azure-key".to_owned()),
            ..ProviderKeys::default()
        });

        // A mixed worker with no local record re-derives both providers.
        assert_eq!(
            register_image_backends(None, &cfg),
            Some(std::collections::BTreeMap::from([
                ("anthropic".to_owned(), "foundry".to_owned()),
                ("openai".to_owned(), "azure".to_owned()),
            ]))
        );

        // A fully-direct config sends nothing so the registry keeps its stored value.
        let direct = cfg_with_keys(ProviderKeys::default());
        assert_eq!(register_image_backends(None, &direct), None);
    }

    // ── CVM-name collision preflight ─────────────────────────────────────────

    /// A [`PhalaClient`] whose workspace already holds a CVM under the deploy's
    /// `--app-name`. `deploy` is never reached: no Phala Cloud, no docker.
    struct CollidingPhala;

    impl PhalaClient for CollidingPhala {
        fn deploy(
            &self,
            _kms_contract_id: &str,
            _compose_yaml: &str,
            _env_vars: &ProviderKeys,
            _node_secret: &str,
            _registry_creds: Option<&gm_miner_cli::deploy::RegistryCredentials>,
            _boot_timeout_secs: u64,
        ) -> Result<gm_miner_cli::deploy::DeployOutcome> {
            anyhow::bail!("the name-collision preflight must bail before `phala deploy`")
        }

        fn existing_cvm_app_id(&self) -> Result<Option<String>> {
            Ok(Some("app_0a1b2c".to_owned()))
        }
    }

    /// A workspace with no CVM under this name — the free-name case.
    struct FreeNamePhala;

    impl PhalaClient for FreeNamePhala {
        fn deploy(
            &self,
            _kms_contract_id: &str,
            _compose_yaml: &str,
            _env_vars: &ProviderKeys,
            _node_secret: &str,
            _registry_creds: Option<&gm_miner_cli::deploy::RegistryCredentials>,
            _boot_timeout_secs: u64,
        ) -> Result<gm_miner_cli::deploy::DeployOutcome> {
            anyhow::bail!("not exercised")
        }

        fn existing_cvm_app_id(&self) -> Result<Option<String>> {
            Ok(None)
        }
    }

    /// Regression (live testnet): `worker add --app-name <existing>` died inside
    /// `phala deploy` with `A CVM with name '<name>' already exists in this
    /// workspace` — after the image build, with no hint about what to do. The
    /// preflight must catch the collision and name the exact teardown command
    /// (the preflight never deletes the CVM itself: that destroys a running worker).
    #[test]
    fn an_existing_cvm_name_is_rejected_with_the_delete_command() {
        let err = preflight_cvm_name(&CollidingPhala, "gm-testnet-zai-a")
            .expect_err("a colliding CVM name must be rejected before the build");
        let msg = err.to_string();
        assert!(
            msg.contains("gm-testnet-zai-a") && msg.contains("already exists"),
            "must name the colliding CVM: {msg}"
        );
        assert!(
            msg.contains("phala cvms delete app_0a1b2c"),
            "must name the exact teardown command, with the app_id: {msg}"
        );
        assert!(
            msg.contains("destroys"),
            "must say what the delete destroys: {msg}"
        );
    }

    #[test]
    fn a_free_cvm_name_passes_the_preflight() {
        preflight_cvm_name(&FreeNamePhala, "gm-miner-1").expect("a free CVM name must deploy");
        reject_existing_cvm("gm-miner-1", None).expect("no existing CVM, nothing to reject");
    }
}
