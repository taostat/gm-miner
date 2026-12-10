//! The hotkey's workers as the registry sees them: which of them is worker #1,
//! the image each one runs, and the health view for the rest (suspension
//! recovery state and upstream key slots the registry could not verify).

use chrono::{DateTime, Utc};

use crate::config::WorkerRecord;
use crate::deploy::{normalize_hash, ImageVersion};
use crate::types::WorkerEntry;

/// The miner's worker #1: the oldest worker the registry still lists as live.
///
/// `POST /miners/register` — what `deploy` and `register-image` call — refreshes
/// *this* worker's row, so it is the only worker those two commands may target.
/// The registry deregisters workers without the CLI ever hearing about it, so
/// worker #1 can only be read from the live list, never from a local record's
/// position.
///
/// Oldest is `created_at`, tie-broken by the ULID `worker_id` — ULIDs are
/// lexicographically time-ordered, so the tiebreak is also the fallback for a
/// registry build that does not emit `created_at`.
#[must_use]
pub fn first_live_worker_id(live: &[WorkerEntry]) -> Option<&str> {
    live.iter()
        .min_by_key(|w| (w.created_at.as_deref().unwrap_or(""), w.worker_id.as_str()))
        .map(|w| w.worker_id.as_str())
}

/// Whether `endpoint` is the data-plane URL of the Phala CVM `app_id`.
///
/// `gmcli deploy` registers every worker at the dstack TLS-passthrough URL
/// `https://<app_id>-8080s.<node>.phala.network`, and the registry refuses any
/// other shape, so the host's first label names the CVM behind the worker.
/// Comparing it with the `app_id` gmcli tracked for the worker tells whether
/// the registry's worker still runs on that CVM before anything is sent to,
/// or done to, the worker on the strength of the local record.
#[must_use]
pub fn endpoint_serves_cvm(endpoint: &str, app_id: &str) -> bool {
    let app_id = app_id.trim().to_ascii_lowercase();
    if app_id.is_empty() {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let Some((first_label, node_domain)) = host.split_once('.') else {
        return false;
    };
    url.scheme() == "https"
        && url.port().is_none()
        && node_domain.ends_with(".phala.network")
        && first_label == format!("{app_id}-8080s")
}

/// The refusal both `check-streaming` and `worker remove` print when the
/// registry's endpoint for a worker is not the CVM tracked for it locally.
#[must_use]
pub fn endpoint_mismatch(worker_id: &str, endpoint: &str, tracked_app_id: &str) -> String {
    let tracked = if tracked_app_id.trim().is_empty() {
        "no CVM app_id".to_owned()
    } else {
        format!("CVM app_id {tracked_app_id}")
    };
    format!(
        "the registry's endpoint for worker {worker_id} does not belong to the CVM gmcli \
         tracks for it.\n  registered: {endpoint}\n  tracked:    {tracked}"
    )
}

/// Whether the locally-tracked `tracked` is a *secondary* worker — one that
/// `deploy` / `register-image` must refuse, because routing it through
/// `POST /miners/register` would overwrite worker #1's endpoint and secret.
///
/// `live` is the registry's current worker list (`GET /miners/{hotkey}/workers`)
/// and is the only source of truth here. Three cases:
///
/// * **Not yet registered** (empty `worker_id`) — the registry has never seen
///   it, so only the local `provisional_secondary` flag can tell a failed
///   `worker add` from an in-flight worker-#1 (re)deploy.
/// * **Registered but no longer live** — the registry deregistered it. Local
///   records are never pruned, so this record is a ghost: a deploy under its
///   name registers a fresh worker exactly as an untracked `--app-name` would,
///   and there is nothing to overwrite. Not secondary.
/// * **Live** — secondary iff it is not the oldest live worker
///   ([`first_live_worker_id`]).
#[must_use]
pub fn is_secondary_live(tracked: &WorkerRecord, live: &[WorkerEntry]) -> bool {
    if tracked.worker_id.is_empty() {
        return tracked.provisional_secondary;
    }
    if !live.iter().any(|w| w.worker_id == tracked.worker_id) {
        return false;
    }
    first_live_worker_id(live) != Some(tracked.worker_id.as_str())
}

/// One worker's block beneath the `worker list` table: its header, the image
/// it runs, then the recovery view when it is suspended, failing attestation or
/// carrying a dead key.
///
/// `versions` is the registry's full image-version roster, or `None` when it
/// could not be fetched.
#[must_use]
pub fn worker_detail_lines(
    worker: &WorkerEntry,
    versions: Option<&[ImageVersion]>,
    consecutive_ok_required: u32,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        format!("{} ({})", worker.worker_id, worker.status),
        format!("  image           : {}", image_label(worker, versions)),
    ];
    lines.extend(worker_health_lines(worker, consecutive_ok_required, now));
    lines
}

/// Name the image a worker runs by matching its measured compose hash against
/// the registry's image-version roster, with that version's standing.
#[must_use]
pub fn image_label(worker: &WorkerEntry, versions: Option<&[ImageVersion]>) -> String {
    let Some(compose) = worker
        .image_compose_hash
        .as_deref()
        .map(normalize_hash)
        .filter(|hash| !hash.is_empty())
    else {
        return "not reported yet".to_owned();
    };
    let short: String = compose.chars().take(12).collect();
    let Some(versions) = versions else {
        return format!("compose {short} (version lookup failed)");
    };
    let matches: Vec<&ImageVersion> = versions
        .iter()
        .filter(|v| normalize_hash(&v.compose_hash) == compose)
        .collect();
    let Some(version) = matches.first() else {
        return format!("unknown image (compose {short})");
    };
    let name = version
        .git_tag
        .clone()
        .unwrap_or_else(|| format!("compose {short}"));
    // One compose hash can be published once per OS image, each row with its
    // own standing, and the worker list does not report which OS image a
    // worker runs. When those rows disagree, no single standing is true.
    let standing_differs = matches.iter().any(|v| {
        v.status != version.status || v.deprecation_end_epoch != version.deprecation_end_epoch
    });
    if standing_differs {
        return format!("{name} (standing ambiguous — it differs by OS image)");
    }
    match (version.status.as_str(), version.deprecation_end_epoch) {
        ("deprecated", Some(epoch)) => format!("{name} (deprecated — grace ends epoch {epoch})"),
        ("deprecated", None) => format!("{name} (deprecated — no grace window)"),
        (status, _) => format!("{name} ({status})"),
    }
}

/// The recovery view for a worker that is suspended, failing attestation or
/// carrying a dead key. A healthy worker renders nothing.
fn worker_health_lines(
    worker: &WorkerEntry,
    consecutive_ok_required: u32,
    now: DateTime<Utc>,
) -> Vec<String> {
    let dead = dead_slot_lines(worker);
    // `suspended_at` is only ever set, never cleared, so a restored worker still
    // carries a stale one — `status` is the only truthful source.
    let suspended = worker.status == "suspended";
    // The registry clears this on a healthy probe, so a present value always
    // describes the worker's current failure. It is also what makes a
    // `failed_attestation` or `unreachable` worker render anything at all:
    // before it existed those statuses printed a bare row and no explanation.
    let cause = worker
        .attestation_error
        .as_deref()
        .map(str::trim)
        .filter(|cause| !cause.is_empty());
    if !suspended && dead.is_empty() && cause.is_none() {
        return Vec::new();
    }

    let mut lines = Vec::new();
    // Verbatim, not translated. The registry owns this vocabulary; a second
    // copy here would drift from it exactly as `ineligible_reasons`' docstring
    // warns, and an unrecognised cause must still reach the operator.
    if let Some(cause) = cause {
        lines.push(format!("  cause           : {cause}"));
    }
    if suspended {
        if let Some(since) = worker.suspended_at.as_deref() {
            lines.push(format!("  suspended since : {since}"));
        }
        if let Some(seen) = worker.last_seen_at.as_deref() {
            lines.push(format!("  last seen       : {seen}"));
        }
        match worker.next_probe_at.as_deref() {
            Some(next) => lines.push(format!(
                "  next re-probe   : {next}{}",
                relative_suffix(next, now)
            )),
            None => lines.push("  next re-probe   : on the next control-loop cycle".to_owned()),
        }
        // A registry that predates the threshold omits it, and "0 of 0 probes"
        // reads as nonsense — report only what that registry actually told us.
        if consecutive_ok_required > 0 {
            lines.push(format!(
                "  to recover      : {} of {} consecutive good probes so far (re-probe attempt {})",
                worker.consecutive_ok, consecutive_ok_required, worker.suspended_reprobe_attempt,
            ));
        } else {
            lines.push(format!(
                "  to recover      : {} consecutive good probes so far (re-probe attempt {})",
                worker.consecutive_ok, worker.suspended_reprobe_attempt,
            ));
        }
        lines.push(
            "  The registry re-probes on its own — fix the worker and it restores itself."
                .to_owned(),
        );
    }
    lines.extend(dead);
    lines
}

/// Name the upstream key slots the registry could not verify.
///
/// The slot id is HMAC-derived from the key, so the operator can re-derive it
/// locally to identify which of its keys this is.
#[must_use]
pub fn dead_slot_lines(worker: &WorkerEntry) -> Vec<String> {
    let mut lines = Vec::new();
    for (provider, slots) in &worker.provider_slot_status {
        for (slot_id, state) in slots {
            if state.status.as_deref() == Some("verified") {
                continue;
            }
            lines.push(format!(
                "  unverified key  : {provider} slot {slot_id} — the registry could not use this key"
            ));
        }
    }
    lines
}

/// Empty when the timestamp does not parse — a display aid must never fail the
/// command.
#[must_use]
pub fn relative_suffix(timestamp: &str, now: DateTime<Utc>) -> String {
    let Ok(at) = DateTime::parse_from_rfc3339(timestamp) else {
        return String::new();
    };
    let delta = at.with_timezone(&Utc) - now;
    let secs = delta.num_seconds();
    if secs <= 0 {
        return " (due now)".to_owned();
    }
    if secs < 60 {
        return format!(" (in {secs}s)");
    }
    format!(" (in {}m)", secs / 60)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test assertions intentionally panic on unexpected values"
)]
mod tests {
    use super::{
        endpoint_serves_cvm, first_live_worker_id, image_label, is_secondary_live,
        worker_detail_lines, worker_health_lines, DateTime, ImageVersion, Utc, WorkerEntry,
        WorkerRecord,
    };

    fn worker_entry(status: &str) -> WorkerEntry {
        serde_json::from_value(serde_json::json!({
            "worker_id": "01J0A",
            "endpoint": "https://w1.example.org:8443",
            "status": status,
            "last_attestation_at": null,
        }))
        .expect("decode minimal worker entry")
    }

    /// A live worker row as `GET /miners/{hotkey}/workers` returns it.
    fn live(worker_id: &str, created_at: &str) -> WorkerEntry {
        serde_json::from_value(serde_json::json!({
            "worker_id": worker_id,
            "endpoint": format!("https://{worker_id}.example.org"),
            "status": "active",
            "last_attestation_at": null,
            "created_at": created_at,
        }))
        .expect("decode live worker entry")
    }

    fn record(worker_id: &str, app_name: &str) -> WorkerRecord {
        WorkerRecord {
            worker_id: worker_id.to_owned(),
            app_id: format!("app_{app_name}"),
            app_name: app_name.to_owned(),
            node_secret: "s".to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn first_live_worker_is_the_oldest_row_not_the_first_returned() {
        let workers = vec![
            live("01J0C", "2026-07-03T00:00:00Z"),
            live("01J0A", "2026-07-01T00:00:00Z"),
            live("01J0B", "2026-07-02T00:00:00Z"),
        ];
        assert_eq!(first_live_worker_id(&workers), Some("01J0A"));
        assert_eq!(first_live_worker_id(&[]), None);
    }

    #[test]
    fn first_live_worker_falls_back_to_the_ulid_without_created_at() {
        // A registry build that omits `created_at` still orders correctly:
        // ULIDs are lexicographically time-ordered.
        let workers = vec![worker_entry("active"), {
            let mut older = worker_entry("active");
            older.worker_id = "01J00".to_owned();
            older
        }];
        assert_eq!(first_live_worker_id(&workers), Some("01J00"));
    }

    /// Regression: the deregistered workers ahead of the live one in the local
    /// list must not make the live one look secondary.
    ///
    /// The operator's config held three testnet records — two whose registry
    /// rows were deregistered, then the one live worker. A positional check
    /// called the live worker "worker #2" and refused to redeploy the only
    /// worker actually serving.
    #[test]
    fn the_only_live_worker_is_never_secondary_whatever_its_local_position() {
        let workers = vec![live("01J0Z", "2026-07-03T00:00:00Z")];

        // Position 1 and 2 locally, both deregistered: ghosts, not worker #1.
        assert!(!is_secondary_live(&record("01J0A", "gm-miner-2"), &workers));
        assert!(!is_secondary_live(
            &record("01J0B", "gm-miner-slots"),
            &workers
        ));
        // Position 3 locally, and the registry's only live worker.
        assert!(!is_secondary_live(
            &record("01J0Z", "gm-miner-zai"),
            &workers
        ));
    }

    /// The invariant the guard exists for: a genuinely-secondary *live* worker
    /// must stay off `/miners/register`, which would overwrite worker #1.
    #[test]
    fn a_live_worker_that_is_not_the_oldest_is_secondary() {
        let workers = vec![
            live("01J0A", "2026-07-01T00:00:00Z"),
            live("01J0B", "2026-07-02T00:00:00Z"),
        ];
        assert!(!is_secondary_live(&record("01J0A", "gm-miner-1"), &workers));
        assert!(is_secondary_live(&record("01J0B", "gm-miner-2"), &workers));
    }

    #[test]
    fn provisional_stubs_are_classified_by_their_flag_alone() {
        let workers = vec![live("01J0A", "2026-07-01T00:00:00Z")];

        // An in-flight worker-#1 (re)deploy: retryable through `deploy`.
        let primary_stub = record("", "gm-miner-1b");
        assert!(!is_secondary_live(&primary_stub, &workers));

        // A `worker add` that launched a CVM but never registered: still must
        // not be routed through the worker-#1 path.
        let secondary_stub = WorkerRecord {
            provisional_secondary: true,
            ..record("", "gm-miner-3")
        };
        assert!(is_secondary_live(&secondary_stub, &workers));
        // …and with no live workers at all (a wiped registry), unchanged.
        assert!(is_secondary_live(&secondary_stub, &[]));
        assert!(!is_secondary_live(&primary_stub, &[]));
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-07-11T09:00:00+00:00")
            .expect("parse fixed now")
            .with_timezone(&Utc)
    }

    #[test]
    fn healthy_worker_renders_no_health_block() {
        assert_eq!(
            worker_health_lines(&worker_entry("active"), 2, now()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_restored_worker_with_a_stale_suspended_at_renders_nothing() {
        let mut worker = worker_entry("active");
        worker.suspended_at = Some("2026-07-11T08:30:00+00:00".to_owned());
        worker.suspended_reprobe_attempt = 3;

        assert_eq!(worker_health_lines(&worker, 2, now()), Vec::<String>::new());
    }

    #[test]
    fn suspended_worker_reports_next_probe_and_recovery_threshold() {
        let mut worker = worker_entry("suspended");
        worker.suspended_at = Some("2026-07-11T08:30:00+00:00".to_owned());
        worker.next_probe_at = Some("2026-07-11T09:02:00+00:00".to_owned());
        worker.consecutive_ok = 1;
        worker.suspended_reprobe_attempt = 3;

        let rendered = worker_detail_lines(&worker, None, 2, now()).join("\n");
        assert!(rendered.contains("01J0A (suspended)"));
        assert!(rendered.contains("suspended since : 2026-07-11T08:30:00+00:00"));
        assert!(rendered.contains("next re-probe   : 2026-07-11T09:02:00+00:00 (in 2m)"));
        assert!(rendered.contains("1 of 2 consecutive good probes"));
        assert!(rendered.contains("re-probe attempt 3"));
    }

    /// Before the registry recorded a cause, a `failed_attestation` worker
    /// rendered a bare table row and nothing else — the operator was told to
    /// fix "attestation" without being told which of four unrelated faults it
    /// was. The cause is what makes this status explain itself.
    #[test]
    fn a_failed_attestation_worker_reports_its_cause() {
        let mut worker = worker_entry("failed_attestation");
        worker.attestation_error = Some("tcb status OutOfDate".to_owned());

        let rendered = worker_detail_lines(&worker, None, 2, now()).join("\n");
        assert!(rendered.contains("01J0A (failed_attestation)"));
        assert!(rendered.contains("cause           : tcb status OutOfDate"));
    }

    /// A suspended worker's cause explains why it went down, so it renders
    /// alongside the recovery view rather than replacing it.
    #[test]
    fn a_suspended_worker_reports_its_cause_and_its_recovery_view() {
        let mut worker = worker_entry("suspended");
        worker.attestation_error = Some("worker_unreachable".to_owned());
        worker.suspended_at = Some("2026-07-11T08:30:00+00:00".to_owned());
        worker.consecutive_ok = 1;

        let rendered = worker_health_lines(&worker, 2, now()).join("\n");
        assert!(rendered.contains("cause           : worker_unreachable"));
        assert!(rendered.contains("1 of 2 consecutive good probes"));
    }

    /// A registry deployed before the field existed omits it entirely, and an
    /// empty string is not a cause. Neither may turn a healthy worker into one
    /// that renders an empty explanation block.
    #[test]
    fn an_absent_or_blank_cause_renders_nothing_for_a_healthy_worker() {
        assert_eq!(
            worker_health_lines(&worker_entry("active"), 2, now()),
            Vec::<String>::new()
        );

        let mut blank = worker_entry("active");
        blank.attestation_error = Some("   ".to_owned());
        assert_eq!(worker_health_lines(&blank, 2, now()), Vec::<String>::new());
    }

    #[test]
    fn an_old_registry_omitting_the_threshold_does_not_render_zero_of_zero() {
        let mut worker = worker_entry("suspended");
        worker.consecutive_ok = 1;

        let rendered = worker_health_lines(&worker, 0, now()).join("\n");
        assert!(rendered.contains("1 consecutive good probes"));
        assert!(!rendered.contains("of 0"));
    }

    #[test]
    fn a_due_probe_reads_due_now_and_an_unparseable_one_is_dropped() {
        let mut worker = worker_entry("suspended");
        worker.next_probe_at = Some("2026-07-11T08:59:00+00:00".to_owned());
        assert!(worker_health_lines(&worker, 2, now())
            .join("\n")
            .contains("(due now)"));

        worker.next_probe_at = Some("not-a-timestamp".to_owned());
        let rendered = worker_health_lines(&worker, 2, now()).join("\n");
        assert!(rendered.contains("next re-probe   : not-a-timestamp"));
        assert!(!rendered.contains("(in "));
    }

    #[test]
    fn an_active_worker_with_a_dead_key_slot_still_reports_it() {
        let mut worker = worker_entry("active");
        worker.provider_slot_status = serde_json::from_value(serde_json::json!({
            "openai": {
                "AAAAAAAAAAAA": {"status": "verified"},
                "BBBBBBBBBBBB": {"status": "unverified"},
            }
        }))
        .expect("decode slot status");

        let rendered = worker_detail_lines(&worker, None, 2, now()).join("\n");
        assert!(rendered.contains("01J0A (active)"));
        assert!(rendered.contains("unverified key  : openai slot BBBBBBBBBBBB"));
        assert!(!rendered.contains("AAAAAAAAAAAA"));
        assert!(!rendered.contains("suspended since"));
    }

    #[test]
    fn a_suspended_worker_with_a_dead_slot_gets_one_header() {
        let mut worker = worker_entry("suspended");
        worker.provider_slot_status = serde_json::from_value(serde_json::json!({
            "openai": {"BBBBBBBBBBBB": {"status": "unverified"}}
        }))
        .expect("decode slot status");

        let lines = worker_detail_lines(&worker, None, 2, now());
        assert_eq!(
            lines.iter().filter(|l| l.contains("01J0A (")).count(),
            1,
            "one header, not one per block: {lines:?}"
        );
    }

    #[test]
    fn a_healthy_worker_renders_its_header_and_image_only() {
        let mut worker = worker_entry("active");
        worker.image_compose_hash = Some("a".repeat(64));
        let versions = [version(&"a".repeat(64), Some("v0.5.22"), "supported", None)];

        assert_eq!(
            worker_detail_lines(&worker, Some(&versions), 2, now()),
            vec![
                String::new(),
                "01J0A (active)".to_owned(),
                "  image           : v0.5.22 (supported)".to_owned(),
            ]
        );
    }

    fn version(compose: &str, tag: Option<&str>, status: &str, grace: Option<u64>) -> ImageVersion {
        ImageVersion {
            git_tag: tag.map(str::to_owned),
            compose_hash: compose.to_owned(),
            os_image_hash: "b".repeat(64),
            status: status.to_owned(),
            deprecation_end_epoch: grace,
            notes: None,
            created_at: "2026-11-01T00:00:00Z".to_owned(),
            image_ref: None,
            features: Vec::new(),
        }
    }

    fn running(compose: Option<&str>) -> WorkerEntry {
        let mut worker = worker_entry("active");
        worker.image_compose_hash = compose.map(str::to_owned);
        worker
    }

    #[test]
    fn image_label_names_the_version_and_its_standing() {
        let supported = "a".repeat(64);
        let deprecated = "c".repeat(64);
        let revoked = "d".repeat(64);
        let no_window = "e".repeat(64);
        let untagged = "f".repeat(64);
        let versions = [
            version(&supported, Some("v0.5.22"), "supported", None),
            version(&deprecated, Some("v0.5.21"), "deprecated", Some(26_273)),
            version(&revoked, Some("v0.5.11"), "revoked", None),
            version(&no_window, Some("v0.5.10"), "deprecated", None),
            version(&untagged, None, "supported", None),
        ];
        let label = |hash: &str| image_label(&running(Some(hash)), Some(&versions));

        assert_eq!(label(&supported), "v0.5.22 (supported)");
        assert_eq!(
            label(&deprecated),
            "v0.5.21 (deprecated — grace ends epoch 26273)"
        );
        assert_eq!(label(&revoked), "v0.5.11 (revoked)");
        assert_eq!(label(&no_window), "v0.5.10 (deprecated — no grace window)");
        assert_eq!(label(&untagged), "compose ffffffffffff (supported)");
    }

    /// Real on testnet: the dstack-0.6.0 migration published one compose hash
    /// under two OS images with different standings.
    #[test]
    fn image_label_is_ambiguous_when_rows_for_one_compose_disagree() {
        let compose = "a".repeat(64);
        let mut other_os = version(&compose, Some("v0.5.22"), "supported", None);
        other_os.os_image_hash = "c".repeat(64);
        let worker = running(Some(&compose));

        let disagree = [
            version(&compose, Some("v0.5.22"), "revoked", None),
            other_os,
        ];
        assert_eq!(
            image_label(&worker, Some(&disagree)),
            "v0.5.22 (standing ambiguous — it differs by OS image)"
        );

        let grace_differs = [
            version(&compose, Some("v0.5.22"), "deprecated", Some(26_273)),
            version(&compose, Some("v0.5.22"), "deprecated", Some(26_300)),
        ];
        assert_eq!(
            image_label(&worker, Some(&grace_differs)),
            "v0.5.22 (standing ambiguous — it differs by OS image)"
        );

        let agree = [
            version(&compose, Some("v0.5.22"), "supported", None),
            version(&compose, Some("v0.5.22"), "supported", None),
        ];
        assert_eq!(image_label(&worker, Some(&agree)), "v0.5.22 (supported)");
    }

    #[test]
    fn image_label_matches_a_prefixed_or_uppercase_compose_hash() {
        let versions = [version(&"a".repeat(64), Some("v0.5.22"), "supported", None)];
        let worker = running(Some(&format!("sha256:{}", "A".repeat(64))));

        assert_eq!(image_label(&worker, Some(&versions)), "v0.5.22 (supported)");
    }

    #[test]
    fn image_label_without_a_match_lookup_or_hash() {
        let versions = [version(&"a".repeat(64), Some("v0.5.22"), "supported", None)];
        let other = format!("0123456789ab{}", "9".repeat(52));

        assert_eq!(
            image_label(&running(Some(&other)), Some(&versions)),
            "unknown image (compose 0123456789ab)"
        );
        assert_eq!(
            image_label(&running(Some(&other)), None),
            "compose 0123456789ab (version lookup failed)"
        );
        assert_eq!(
            image_label(&running(None), Some(&versions)),
            "not reported yet"
        );
        assert_eq!(image_label(&running(Some("")), None), "not reported yet");
    }

    #[test]
    fn endpoint_serves_only_the_tracked_cvm() {
        let app_id = "0123456789abcdef0123456789abcdef01234567";
        for endpoint in [
            format!("https://{app_id}-8080s.dstack-pha-prod9.phala.network"),
            format!(
                "https://{}-8080s.DSTACK-prod5.phala.network/",
                app_id.to_uppercase()
            ),
        ] {
            assert!(endpoint_serves_cvm(&endpoint, app_id), "{endpoint}");
        }
        for endpoint in [
            format!("http://{app_id}-8080s.dstack-prod5.phala.network"),
            format!("https://{app_id}-8080s.dstack-prod5.phala.network:8443"),
            format!("https://{app_id}-8080.dstack-prod5.phala.network"),
            format!("https://{app_id}-8080s.phala.network"),
            format!("https://{app_id}-8080s.dstack-prod5.phala.network.evil.example"),
            format!("https://{app_id}-8080s.evilphala.network"),
            format!("https://x{app_id}-8080s.dstack-prod5.phala.network"),
            "https://fedcba9876543210fedcba9876543210fedcba98-8080s.dstack-prod5.phala.network"
                .to_owned(),
            "not a url".to_owned(),
        ] {
            assert!(!endpoint_serves_cvm(&endpoint, app_id), "{endpoint}");
        }
        let endpoint = format!("https://{app_id}-8080s.dstack-prod5.phala.network");
        assert!(!endpoint_serves_cvm(&endpoint, ""));
        assert!(!endpoint_serves_cvm(&endpoint, "  "));
    }
}
