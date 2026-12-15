//! The GM observer uses the same attested gateway connection and GPU appraisal as a buyer.
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::{checkpoint, deployment::PolicyUse, lock, tee_evidence, NearVerifier};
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

fn same_mirror(
    first: &BTreeMap<(String, String), View>,
    other: &BTreeMap<(String, String), View>,
) -> bool {
    first.len() == other.len()
        && first.iter().all(|(key, view)| {
            other.get(key).is_some_and(|previous| {
                view.key == previous.key
                    && view.boot == previous.boot
                    && view.visible == previous.visible
                    && view.history == previous.history
            })
        })
}

impl Survey {
    fn take_mirror(&self, listed: usize) -> Result<Mirror> {
        let mut mirror = BTreeMap::new();
        let requested = lock(&self.requested)
            .take()
            .context("missing survey request time")?;
        let rows = std::mem::take(&mut *lock(&self.results));
        ensure!(rows.len() == listed, "incomplete replica results");
        for mut row in rows {
            // The next log can include deployments made while this report was in flight.
            ensure!(requested <= row.observed, "survey clock regressed");
            row.observed = requested;
            ensure!(
                mirror
                    .insert((row.model.clone(), row.instance.clone()), row)
                    .is_none(),
                "duplicate replica"
            );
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
        model: &str,
        instance: &str,
        boot: &str,
        key: &str,
        actions: Vec<Value>,
        now: u64,
    ) -> Result<Observation> {
        if let Some(previous) = self
            .previous
            .iter()
            .find(|view| view.is_for(model, instance, boot, key))
        {
            let previous_start =
                super::deployment::lifetime_start(&previous.history).map(|(_, action)| action);
            if previous_start.is_some()
                && previous_start
                    == super::deployment::lifetime_start(&actions).map(|(_, action)| action)
            {
                let view = previous.advance(&actions, now)?;
                let (deployed, witnesses) = self
                    .deployments
                    .check_lifetime_and_witnesses(&view.history, model)?;
                return Ok(Observation {
                    view,
                    deployed,
                    witnesses,
                });
            }
        }
        super::deployment::lifetime_start(&actions)
            .context("new deployment has no manager start")?;
        let (deployed, witnesses) = self
            .deployments
            .check_lifetime_and_witnesses(&actions, model)
            .context("new manager lifetime requires a positive deployment")?;
        let view = View {
            model: model.to_owned(),
            instance: instance.to_owned(),
            key: key.to_owned(),
            boot: boot.to_owned(),
            observed: now,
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
        let survey = Arc::new(Survey {
            directory: directory.map(Path::to_owned),
            address: Mutex::default(),
            requested: Mutex::default(),
            deployments,
            previous,
            results: Mutex::default(),
        });
        self.survey = Some(survey.clone());
        let mirrors = self.collect_mirrors(&survey, addresses, target).await?;
        let output = output.to_owned();
        super::blocking(move || write_candidate(mirrors, target, allowlist, &output)).await
    }
}

type Mirror = BTreeMap<(String, String), View>;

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
        consensus
            .values()
            .all(|v| issued.checked_sub(v.observed).is_some_and(|age| age < 1800)),
        "survey took too long"
    );
    let doc = Document {
        format: checkpoint::SCOPED_FORMAT.to_owned(),
        policy: hex::encode(Sha256::digest(&allowlist)),
        allowlist: Some(allowlist),
        model: Some(target.model.to_owned()),
        issued,
        expires: issued + checkpoint::TTL,
        views: consensus.into_values().collect(),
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
        let survey = Survey {
            deployments: super::super::deployment::compiled().unwrap().clone(),
            previous: vec![],
            directory: None,
            address: Mutex::default(),
            requested: Mutex::default(),
            results: Mutex::new(vec![view]),
        };
        survey
            .archive(target, &[0; 32], requested, axum::body::Bytes::new())
            .await
            .unwrap();
        let prior = survey.take_mirror(1).unwrap().into_values().next().unwrap();
        let deploy = json!({"action":"compose_up","timestamp":"1970-01-01T00:01:50Z"});
        let next = prior.advance(&[start, deploy], 200).unwrap();
        assert_eq!(next.visible, [0, 1]);
        assert_eq!(prior.observed, 100);
    }
}
