//! The GM observer uses the same attested gateway connection and GPU appraisal as a buyer.
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::{
    checkpoint, deployment::PolicyUse, evidence::BootEvidence, lock, tee_evidence, NearVerifier,
};
use checkpoint::{Document, View};

pub(super) struct Survey {
    pub deployments: super::deployment::Allowlist,
    previous: Vec<View>,
    directory: Option<PathBuf>,
    address: Mutex<Option<IpAddr>>,
    requested: Mutex<Option<u64>>,
    pub results: Mutex<Vec<View>>,
}

pub(super) struct Observation {
    pub view: View,
    pub deployed: String,
    pub witnesses: BTreeSet<usize>,
}

/// Two entries for one replica agree on everything but when they were observed.
fn same_view(first: &View, other: &View) -> bool {
    first.key == other.key
        && first.boot == other.boot
        && first.visible == other.visible
        && first.history == other.history
}

fn same_mirror(first: &Mirror, other: &Mirror) -> bool {
    first.len() == other.len()
        && first.iter().all(|(key, (view, count))| {
            other
                .get(key)
                .is_some_and(|(previous, listed)| count == listed && same_view(view, previous))
        })
}

impl Survey {
    pub(super) fn new(
        deployments: super::deployment::Allowlist,
        previous: Vec<View>,
        directory: Option<PathBuf>,
    ) -> Self {
        Self {
            deployments,
            previous,
            directory,
            address: Mutex::default(),
            requested: Mutex::default(),
            results: Mutex::default(),
        }
    }

    fn take_mirror(&self, listed: usize) -> Result<Mirror> {
        let mut mirror: Mirror = BTreeMap::new();
        let requested = lock(&self.requested)
            .take()
            .context("missing survey request time")?;
        let rows = std::mem::take(&mut *lock(&self.results));
        ensure!(rows.len() == listed, "incomplete replica results");
        for mut row in rows {
            // The next log can include deployments made while this report was in flight.
            ensure!(requested <= row.observed, "survey clock regressed");
            row.observed = requested;
            match mirror.entry((row.model.clone(), row.instance.clone())) {
                Entry::Occupied(mut entry) => {
                    let (previous, count) = entry.get_mut();
                    ensure!(same_view(previous, &row), "duplicate replica");
                    *count += 1;
                }
                Entry::Vacant(entry) => {
                    entry.insert((row, 1));
                }
            }
        }
        Ok(mirror)
    }

    pub async fn archive(
        &self,
        target: super::NearTarget,
        nonce: &[u8; 32],
        requested: chrono::DateTime<chrono::Utc>,
        body: axum::body::Bytes,
    ) -> Result<()> {
        *lock(&self.requested) = Some(requested.timestamp().try_into()?);
        let Some(directory) = self.directory.clone() else {
            return Ok(());
        };
        let nonce = hex::encode(nonce);
        let received = chrono::Utc::now();
        let address = (*lock(&self.address)).context("no address selected for observation")?;
        super::blocking(move || {
            let meta = serde_json::json!({"model":target.model, "gateway_ip":address, "nonce":nonce,
                "requested_at":requested, "received_at":received});
            std::fs::write(directory.join(format!("{nonce}.json")), body)?;
            std::fs::write(
                directory.join(format!("{nonce}.meta")),
                serde_json::to_vec(&meta)?,
            )?;
            Ok(())
        })
        .await
    }

    pub fn observe(
        &self,
        identity: checkpoint::ViewIdentity<'_>,
        boot_evidence: &BootEvidence,
        actions: Vec<Value>,
        now: Duration,
    ) -> Result<Observation> {
        super::deployment::lifetime_start(&actions)
            .context("new deployment has no manager start")?;
        if let Some(previous) = checkpoint::matching_view(&self.previous, &identity, boot_evidence)
        {
            let view = previous.advance(&actions, now)?;
            let (deployed, witnesses) = self
                .deployments
                .check_lifetime_and_witnesses(&view.history, identity.model)?;
            return Ok(Observation {
                view,
                deployed,
                witnesses,
            });
        }
        let (deployed, witnesses) = self
            .deployments
            .check_lifetime_and_witnesses(&actions, identity.model)
            .context("new manager lifetime requires a positive deployment")?;
        let view = View {
            model: identity.model.to_owned(),
            instance: identity.instance.to_owned(),
            key: identity.key.to_owned(),
            boot: boot_evidence.boot(),
            observed: now.as_secs(),
            visible: (0..actions.len()).collect(),
            history: actions,
        };
        Ok(Observation {
            view,
            deployed,
            witnesses,
        })
    }
}

/// Inputs to one complete survey of a model across all gateway addresses.
pub struct Collection<'a> {
    pub target: super::NearTarget,
    pub allowlist: &'a str,
    pub previous: Option<&'a Path>,
    pub output: &'a Path,
    pub directory: Option<&'a Path>,
}

impl NearVerifier {
    fn predecessor(
        previous: Option<&Path>,
        target: super::NearTarget,
        allowlist: &str,
        deployments: &super::deployment::Allowlist,
    ) -> Result<Vec<View>> {
        let previous = match previous {
            Some(path) => {
                let (doc, revision) =
                    checkpoint::decode(&checkpoint::read_file(path)?, tee_evidence::unix_now()?)?;
                ensure!(
                    doc.model
                        .as_deref()
                        .is_none_or(|model| model == target.model),
                    "predecessor belongs to another model"
                );
                if let Some(revision) = revision {
                    ensure!(
                        revision < deployments.revision()
                            || doc.allowlist.as_deref() == Some(allowlist),
                        "survey policy regressed or changed within a revision"
                    );
                }
                doc.views
            }
            None => Vec::new(),
        };
        Ok(previous)
    }

    async fn collect_mirrors(
        &self,
        survey: &Survey,
        addresses: &[IpAddr],
        target: super::NearTarget,
    ) -> Result<Vec<Mirror>> {
        let mut mirrors = Vec::with_capacity(addresses.len());
        for address in addresses {
            *lock(&survey.address) = Some(*address);
            let tally = self.preflight(target, Some(*address)).await?;
            ensure!(
                tally.listed > 0 && tally.listed == tally.verified,
                "incomplete gateway survey"
            );
            mirrors.push(survey.take_mirror(tally.listed)?);
        }
        Ok(mirrors)
    }

    /// Write an unsigned candidate after every listed replica passes on each address.
    /// The signing service publishes only a successful, complete survey.
    ///
    /// # Errors
    ///
    /// Any failed appraisal, discontinuity or disagreement blocks issuance.
    pub async fn checkpoint_candidate(
        mut self,
        addresses: &[IpAddr],
        options: Collection<'_>,
    ) -> Result<()> {
        let Collection {
            target,
            allowlist,
            previous,
            output,
            directory,
        } = options;
        ensure!(!addresses.is_empty(), "no gateway addresses");
        let allowlist = allowlist.to_owned();
        let previous = previous.map(Path::to_owned);
        let (deployments, previous, allowlist) = super::blocking(move || {
            let deployments =
                super::deployment::Allowlist::reviewed(&allowlist, PolicyUse::Current)?;
            let prior = Self::predecessor(previous.as_deref(), target, &allowlist, &deployments)?;
            Ok((deployments, prior, allowlist))
        })
        .await?;
        if let Some(path) = directory {
            tokio::fs::create_dir(path).await?;
        }
        let survey = Arc::new(Survey::new(
            deployments,
            previous,
            directory.map(Path::to_owned),
        ));
        self.survey = Some(survey.clone());
        let mirrors = self.collect_mirrors(&survey, addresses, target).await?;
        let output = output.to_owned();
        super::blocking(move || write_candidate(mirrors, target, allowlist, &output)).await
    }
}

/// Per (model, instance): the view and how many report entries carried it.
type Mirror = BTreeMap<(String, String), (View, usize)>;

fn write_candidate(
    mirrors: Vec<Mirror>,
    target: super::NearTarget,
    allowlist: String,
    output: &Path,
) -> Result<()> {
    let mut mirrors = mirrors.into_iter();
    let consensus = mirrors.next().context("no gateway addresses")?;
    ensure!(
        mirrors.all(|mirror| same_mirror(&consensus, &mirror)),
        "gateway addresses disagree on model deployments"
    );
    let issued = tee_evidence::unix_now()?;
    ensure!(
        consensus.values().all(|(view, _)| issued
            .checked_sub(view.observed)
            .is_some_and(|age| age < 1800)),
        "survey took too long"
    );
    let doc = Document {
        format: checkpoint::SCOPED_FORMAT.to_owned(),
        policy: hex::encode(Sha256::digest(&allowlist)),
        allowlist: Some(allowlist),
        model: Some(target.model.to_owned()),
        issued,
        expires: issued + checkpoint::TTL,
        views: consensus.into_values().map(|(view, _)| view).collect(),
    };
    let payload = serde_json::to_string(&doc)?;
    checkpoint::check_envelope_size(&payload)?;
    std::fs::write(output, payload)?;
    Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "fixed survey times and actions")]
mod tests {
    use super::*;
    use serde_json::json;

    fn replica() -> View {
        View {
            model: "z-ai/glm-5.3-flash".into(),
            instance: "instance".into(),
            key: "key".into(),
            boot: BootEvidence::default().boot(),
            observed: 110,
            visible: vec![0, 2],
            history: vec![
                json!({"action": "compose_manager_started"}),
                json!({"action": "compose_down"}),
                json!({"action": "compose_up"}),
            ],
        }
    }

    fn survey(rows: Vec<View>) -> Survey {
        let mut survey = Survey::new(
            super::super::deployment::compiled().unwrap().clone(),
            vec![],
            None,
        );
        *survey.requested.get_mut().unwrap() = Some(100);
        *survey.results.get_mut().unwrap() = rows;
        survey
    }

    fn identity() -> checkpoint::ViewIdentity<'static> {
        checkpoint::ViewIdentity {
            model: "z-ai/glm-5.3-flash",
            instance: "instance",
            key: "key",
        }
    }

    fn assert_duplicate_replica(first: View, second: View) {
        let left = survey(vec![first.clone()]).take_mirror(1).unwrap();
        let right = survey(vec![second.clone()]).take_mirror(1).unwrap();
        assert!(!same_mirror(&left, &right));

        let error = survey(vec![first, second]).take_mirror(2).unwrap_err();
        assert!(
            format!("{error:#}").contains("duplicate replica"),
            "{error:#}"
        );
    }

    fn glm_survey() -> (Survey, Vec<Value>) {
        let mut survey = survey(vec![]);
        survey.deployments = super::super::deployment::Allowlist::reviewed(
            include_str!("../../tests/fixtures/near/glm-holders-policy.json"),
            PolicyUse::Current,
        )
        .unwrap();
        let raw: Vec<Value> = serde_json::from_str(include_str!(
            "../../tests/fixtures/near/glm-actions-78ca8618.json"
        ))
        .unwrap();
        (survey, raw)
    }

    #[test]
    fn renewal_recovers_a_rotated_deployment_from_a_legacy_projection() {
        let (mut survey, raw) = glm_survey();
        let actions = checkpoint::project(&raw).unwrap();
        // The manager start remains anchored after the last up ages out.
        let now = 1_798_608_000;
        // A previous manager start has aged out too. The legacy projection
        // omitted both images, and only the current one can be refreshed.
        let mut history = actions.clone();
        let mut old = raw[0].clone();
        old["timestamp"] = json!("2026-12-01T00:00:00Z");
        history.insert(0, checkpoint::project(&[old]).unwrap().remove(0));
        for start in &mut history[..2] {
            start.as_object_mut().unwrap().remove("image");
        }
        survey.previous.push(View {
            observed: now - 3600,
            visible: (0..history.len()).collect(),
            history,
            ..replica()
        });
        let mut next = survey
            .observe(
                identity(),
                &BootEvidence::default(),
                actions[..1].to_vec(),
                Duration::from_secs(now),
            )
            .unwrap();
        next.view.retain_witnesses(&next.witnesses);
        assert_eq!(next.view.visible, [0]);
        assert_eq!(next.view.history[0], actions[0]);
        assert_eq!(next.view.history[1]["action"], "compose_up");
    }

    #[test]
    fn renewal_checks_rotated_versions_before_pruning_across_a_restart() {
        let (mut survey, raw) = glm_survey();
        let now = 1_798_608_000; // 2026-12-30 05:20 UTC
        let history = checkpoint::project(&raw).unwrap();
        survey.previous.push(View {
            observed: now - 3600,
            visible: (0..history.len()).collect(),
            history,
            ..replica()
        });
        let mut start = raw[0].clone();
        start["timestamp"] = json!("2026-12-30T05:19:40Z");
        let mut up = raw[13].clone();
        up["timestamp"] = json!("2026-12-30T05:19:50Z");
        let live = checkpoint::project(&[start, up]).unwrap();
        let observe = |survey: &Survey, actions| {
            survey.observe(
                identity(),
                &BootEvidence::default(),
                actions,
                Duration::from_secs(now),
            )
        };
        // The old up cannot supply the new lifetime's deployment.
        assert!(observe(&survey, live[..1].to_vec())
            .is_err_and(|error| error.is::<super::super::deployment::MissingDeployment>()));
        let mut next = observe(&survey, live.clone()).unwrap();
        next.view.retain_witnesses(&next.witnesses);
        assert_eq!(next.view.history, live);
        assert_eq!(next.view.visible, [0, 1]);

        // A revision that drops a rotated utility must fail the same check
        // whether or not the manager restarted.
        let mut policy: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/near/glm-holders-policy.json"
        ))
        .unwrap();
        policy["revision"] = json!(survey.deployments.revision() + 1);
        policy["versions"]
            .as_object_mut()
            .unwrap()
            .remove("prod/util-pull-sage.yaml")
            .unwrap();
        survey.deployments =
            super::super::deployment::Allowlist::reviewed(&policy.to_string(), PolicyUse::Current)
                .unwrap();
        for actions in [survey.previous[0].history[..1].to_vec(), live] {
            assert!(observe(&survey, actions).is_err_and(|error| error
                .to_string()
                .contains("unreviewed prod/util-pull-sage.yaml")));
        }
    }

    #[test]
    fn renewal_cannot_return_to_a_previous_manager_lifetime() {
        let (mut survey, raw) = glm_survey();
        let live = checkpoint::project(&raw).unwrap();
        let mut history = live.clone();
        let mut restart = raw[0].clone();
        restart["timestamp"] = json!("2026-12-24T00:00:00Z");
        let mut deploy = raw[13].clone();
        deploy["timestamp"] = json!("2026-12-24T00:00:01Z");
        history.extend(checkpoint::project(&[restart, deploy]).unwrap());
        // Even when the missing tail is old enough to rotate, its manager
        // cannot be replaced by an earlier start still in the overlap.
        let now = 1_798_608_000 + 86400;
        survey.previous.push(View {
            observed: now - 3600,
            visible: (0..history.len()).collect(),
            history,
            ..replica()
        });
        let result = survey.observe(
            identity(),
            &BootEvidence::default(),
            live,
            Duration::from_secs(now),
        );
        assert!(result.is_err_and(|error| error.to_string().contains("start regressed")));
    }

    #[test]
    fn identical_rows_merge_only_for_the_same_replica() {
        let first = replica();
        let mut second = first.clone();
        second.observed = 120;
        let mut other = first.clone();
        other.instance = "another-instance".into();
        let mirror = survey(vec![first.clone(), other.clone(), second])
            .take_mirror(3)
            .unwrap();
        assert_eq!(mirror.len(), 2);
        for row in [first, other] {
            assert_eq!(mirror[&(row.model, row.instance)].0.observed, 100);
        }
    }

    #[test]
    fn mirrors_with_different_per_instance_counts_do_not_merge() {
        let mut other = replica();
        other.instance = "another-instance".into();
        let first = survey(vec![replica(), replica(), other.clone()])
            .take_mirror(3)
            .unwrap();
        let reordered = survey(vec![other.clone(), replica(), replica()])
            .take_mirror(3)
            .unwrap();
        assert!(same_mirror(&first, &reordered));

        // Same total and same two views, but a different instance appears twice.
        let swapped = survey(vec![replica(), other.clone(), other])
            .take_mirror(3)
            .unwrap();
        assert!(!same_mirror(&first, &swapped));
    }

    #[test]
    fn different_replica_rows_fail() {
        let first = replica();

        let mut history = first.clone();
        history.history[1] = json!({"action": "compose_up"});
        assert_duplicate_replica(first.clone(), history);

        let mut key = first.clone();
        key.key = "another-key".into();
        assert_duplicate_replica(first.clone(), key);

        let mut boot = first.clone();
        boot.boot = "another-boot".into();
        assert_duplicate_replica(first.clone(), boot);

        let mut visible = first.clone();
        visible.visible = vec![0, 1];
        assert_duplicate_replica(first, visible);
    }

    #[test]
    fn replica_count_is_checked_before_merging() {
        for listed in [1, 3] {
            let error = survey(vec![replica(), replica()])
                .take_mirror(listed)
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("incomplete replica results"),
                "{error:#}"
            );
        }
    }

    #[tokio::test]
    async fn a_survey_can_advance_past_a_deployment_during_appraisal() {
        let target = super::super::TARGETS[0];
        let requested = chrono::DateTime::from_timestamp(100, 0).unwrap();
        let start = json!({"action":"compose_manager_started","timestamp":"1970-01-01T00:00:01Z"});
        let view = View {
            model: target.model.to_owned(),
            instance: "instance".into(),
            key: target.pinned_key.into(),
            boot: "boot".into(),
            observed: 190,
            visible: vec![0],
            history: vec![start.clone()],
        };
        let mut survey = Survey::new(
            super::super::deployment::compiled().unwrap().clone(),
            vec![],
            None,
        );
        *survey.results.get_mut().unwrap() = vec![view];
        survey
            .archive(target, &[0; 32], requested, axum::body::Bytes::new())
            .await
            .unwrap();
        let prior = survey
            .take_mirror(1)
            .unwrap()
            .into_values()
            .next()
            .unwrap()
            .0;
        let deploy = json!({"action":"compose_up","timestamp":"1970-01-01T00:01:50Z"});
        let next = prior
            .advance(&[start, deploy], Duration::from_secs(200))
            .unwrap();
        assert_eq!(next.visible, [0, 1]);
        assert_eq!(prior.observed, 100);
    }
}
