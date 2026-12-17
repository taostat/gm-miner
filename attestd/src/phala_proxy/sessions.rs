//! Verified model sessions by id, shared by every request whose receipt names
//! one. Each session is checked, refreshed and re-verified by one request at
//! a time. Requests that waited on a session while its allow-list refresh
//! failed share that failure; a request that arrives after it retries.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tracing::info;

use crate::phala_verify::receipt::SERVED_AT_SKEW;
use crate::phala_verify::session::MAX_SESSION_AGE;
use crate::phala_verify::{
    ComposeAllowList, CoverageError, PhalaError, VerifiedReceipt, VerifiedSession,
};

/// How long after it was first verified a session can still cover a receipt.
const KEEP_FOR: u64 = MAX_SESSION_AGE + SERVED_AT_SKEW;
/// The most sessions kept at once.
const MAX_SESSIONS: usize = 1024;

type Slot = Arc<Entry>;

#[derive(Default)]
struct Entry {
    cached: tokio::sync::Mutex<Cached>,
    /// Allow-list refreshes finished, read without the lock so a request
    /// knows which ones ran while it waited.
    refreshes: AtomicU64,
}

#[derive(Default)]
struct Cached {
    session: Option<VerifiedSession>,
    /// The last refresh, by its number in `refreshes`, if it failed.
    failed_refresh: Option<(u64, PhalaError)>,
}

#[derive(Default)]
pub struct Sessions {
    entries: Mutex<HashMap<String, (u64, Slot)>>,
}

impl Sessions {
    /// Cover `receipt` with its session: the cached result, its allow-list
    /// answer refreshed when stale, or a new verification by `verify`, which
    /// is given the cached result to reuse. `clock` is read once the session
    /// is this request's alone, and coverage is checked again after every
    /// refresh or verification, each at most once.
    ///
    /// # Errors
    ///
    /// Returns the failure of the refresh or of `verify`, or rejects a
    /// receipt the session does not cover. A failure leaves the cached
    /// result in place for other receipts.
    pub async fn cover<C, V, F>(
        &self,
        receipt: &VerifiedReceipt,
        allow_list: &dyn ComposeAllowList,
        clock: C,
        verify: V,
    ) -> Result<(), PhalaError>
    where
        C: Fn() -> Result<u64, PhalaError>,
        V: FnOnce(Option<VerifiedSession>) -> F,
        F: Future<Output = Result<VerifiedSession, PhalaError>>,
    {
        let slot = self.slot(receipt.session_id(), clock()?)?;
        let refreshes_seen = slot.refreshes.load(Ordering::SeqCst);
        let mut cached = slot.cached.lock().await;
        let Cached {
            session: cached,
            failed_refresh,
        } = &mut *cached;
        let mut verify = Some(verify);
        if cached.is_none() {
            let verify = verify.take().ok_or_else(|| unreachable_state("verify"))?;
            *cached = Some(verify(None).await?);
        }
        let mut refreshed = false;
        loop {
            let session = cached
                .as_mut()
                .ok_or_else(|| unreachable_state("session"))?;
            match session.covers(receipt, clock()?) {
                Ok(()) => return Ok(()),
                Err(CoverageError::StaleAllowList) if !refreshed => {
                    if let Some((refresh, error)) = failed_refresh {
                        if *refresh > refreshes_seen {
                            return Err(error.clone());
                        }
                    }
                    let result = session.refresh_allow_list(allow_list, clock()?).await;
                    let refresh = slot.refreshes.fetch_add(1, Ordering::SeqCst) + 1;
                    *failed_refresh = result.as_ref().err().map(|error| (refresh, error.clone()));
                    result?;
                    info!(
                        session = receipt.session_id(),
                        "session allow-list answer refreshed"
                    );
                    refreshed = true;
                }
                Err(CoverageError::Reverify(_)) if verify.is_some() => {
                    let verify = verify.take().ok_or_else(|| unreachable_state("verify"))?;
                    let fresh = verify(Some(session.clone())).await?;
                    *cached = Some(fresh);
                }
                Err(error @ CoverageError::Reject(_)) => return Err(error.into()),
                Err(error) => return Err(PhalaError::Unavailable(error.to_string())),
            }
        }
    }

    /// The slot for `id`. Adding one drops sessions too old to cover any
    /// receipt that no request is still using, then, at [`MAX_SESSIONS`],
    /// the oldest unused one.
    fn slot(&self, id: &str, now: u64) -> Result<Slot, PhalaError> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, slot)) = entries.get(id) {
            return Ok(Arc::clone(slot));
        }
        entries.retain(|_, (first_seen, slot)| {
            now < first_seen.saturating_add(KEEP_FOR) || Arc::strong_count(slot) > 1
        });
        if entries.len() >= MAX_SESSIONS {
            let mut oldest: Option<(u64, String)> = None;
            for (key, (first_seen, slot)) in entries.iter() {
                let unused = Arc::strong_count(slot) == 1;
                if unused && oldest.as_ref().is_none_or(|(seen, _)| first_seen < seen) {
                    oldest = Some((*first_seen, key.clone()));
                }
            }
            let Some((_, key)) = oldest else {
                return Err(PhalaError::Unavailable(
                    "every cached model session is in use".to_owned(),
                ));
            };
            entries.remove(&key);
        }
        let slot = Slot::default();
        entries.insert(id.to_owned(), (now, Arc::clone(&slot)));
        Ok(slot)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

fn unreachable_state(what: &str) -> PhalaError {
    PhalaError::Rejected(format!("session cache lost its {what}"))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "fixture decoding fails the test")]
mod tests {
    use super::*;
    use crate::phala_verify::tests::{
        glm_receipt_for, glm_run, glm_session_id, glm_session_with, receipt_for, OnChain,
        SessionRun, GLM_SERVED_AT,
    };
    use crate::phala_verify::ALLOW_LIST_TTL;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const GPU_LIFE: u64 = 1000;

    /// Verifies the GLM fixture session at `now` under stand-in NVIDIA
    /// verdicts valid for [`GPU_LIFE`] seconds, counting calls and recording
    /// whether a cached result was passed in.
    struct Verifier {
        calls: AtomicUsize,
        reused: Mutex<Vec<bool>>,
        allow_list: OnChain,
    }

    impl Verifier {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                reused: Mutex::new(Vec::new()),
                allow_list: OnChain::allowing(),
            }
        }

        async fn verify(
            &self,
            cached: Option<VerifiedSession>,
            served_at: u64,
            now: u64,
        ) -> Result<VerifiedSession, PhalaError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.reused.lock().unwrap().push(cached.is_some());
            let run = glm_run(&self.allow_list, served_at, now);
            glm_session_with(&SessionRun {
                cached: cached.as_ref(),
                gpus_expire: Some(now + GPU_LIFE),
                ..run
            })
            .await
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    async fn cover(
        sessions: &Sessions,
        verifier: &Verifier,
        allow_list: &OnChain,
        served_at: u64,
        now: u64,
    ) -> Result<(), PhalaError> {
        let receipt = glm_receipt_for(&glm_session_id(), served_at);
        sessions
            .cover(
                &receipt,
                allow_list,
                || Ok(now),
                |cached| verifier.verify(cached, served_at, now),
            )
            .await
    }

    #[tokio::test]
    async fn a_session_is_verified_once_and_reused_while_it_covers() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        cover(
            &sessions,
            &verifier,
            &refresh,
            GLM_SERVED_AT + 5,
            GLM_SERVED_AT + 10,
        )
        .await
        .unwrap();
        assert_eq!(verifier.calls(), 1);
        assert_eq!(refresh.queries(), []);
    }

    #[tokio::test]
    async fn a_stale_allow_list_answer_is_refreshed_without_re_verifying() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT + 1, stale)
            .await
            .unwrap();
        assert_eq!(verifier.calls(), 1);
        assert_eq!(refresh.queries().len(), 1);
    }

    /// An allow-list whose lookups wait until the test lets them answer.
    struct Gated {
        inner: OnChain,
        entered: tokio::sync::Notify,
        gate: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl crate::phala_verify::ComposeAllowList for Gated {
        async fn is_allowed(
            &self,
            query: &crate::phala_verify::ComposeQuery,
        ) -> anyhow::Result<bool> {
            self.entered.notify_one();
            self.gate.notified().await;
            self.inner.is_allowed(query).await
        }
    }

    #[tokio::test]
    async fn receipts_waiting_on_a_stale_session_share_one_refresh() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        cover(
            &sessions,
            &verifier,
            &OnChain::allowing(),
            GLM_SERVED_AT,
            GLM_SERVED_AT,
        )
        .await
        .unwrap();
        let refresh = Gated {
            inner: OnChain::allowing(),
            entered: tokio::sync::Notify::new(),
            gate: tokio::sync::Notify::new(),
        };
        let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
        let waiters = (1..=3).map(|offset| {
            let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT + offset);
            let (sessions, verifier, refresh) = (&sessions, &verifier, &refresh);
            async move {
                sessions
                    .cover(
                        &receipt,
                        refresh,
                        || Ok(stale),
                        |cached| verifier.verify(cached, GLM_SERVED_AT + offset, stale),
                    )
                    .await
            }
        });
        let release = async {
            refresh.entered.notified().await;
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            refresh.gate.notify_one();
        };
        let both = async { tokio::join!(futures_util::future::join_all(waiters), release) };
        let (results, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
            .await
            .unwrap();
        for result in results {
            result.unwrap();
        }
        assert_eq!(refresh.inner.queries().len(), 1);
        assert_eq!(verifier.calls(), 1);
    }

    #[tokio::test]
    async fn receipts_waiting_on_a_failing_refresh_share_its_failure_then_retry() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        cover(
            &sessions,
            &verifier,
            &OnChain::allowing(),
            GLM_SERVED_AT,
            GLM_SERVED_AT,
        )
        .await
        .unwrap();
        let refresh = Gated {
            inner: OnChain::answering(Err("connection refused")),
            entered: tokio::sync::Notify::new(),
            gate: tokio::sync::Notify::new(),
        };
        let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
        let waiters = (1..=3).map(|offset| {
            let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT + offset);
            let (sessions, verifier, refresh) = (&sessions, &verifier, &refresh);
            async move {
                sessions
                    .cover(
                        &receipt,
                        refresh,
                        || Ok(stale),
                        |cached| verifier.verify(cached, GLM_SERVED_AT + offset, stale),
                    )
                    .await
            }
        });
        let release = async {
            refresh.entered.notified().await;
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            refresh.gate.notify_one();
        };
        let both = async { tokio::join!(futures_util::future::join_all(waiters), release) };
        let (results, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
            .await
            .unwrap();
        for result in results {
            let error = result.unwrap_err();
            assert!(matches!(error, PhalaError::Unavailable(_)), "{error}");
        }
        assert_eq!(refresh.inner.queries().len(), 1);

        let allowing = OnChain::allowing();
        cover(&sessions, &verifier, &allowing, GLM_SERVED_AT, stale)
            .await
            .unwrap();
        assert_eq!(allowing.queries().len(), 1, "a later request retries");
        assert_eq!(verifier.calls(), 1);
    }

    #[tokio::test]
    async fn a_failed_or_refused_refresh_fails_the_receipt_and_is_retried_next_time() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let allowing = OnChain::allowing();
        cover(
            &sessions,
            &verifier,
            &allowing,
            GLM_SERVED_AT,
            GLM_SERVED_AT,
        )
        .await
        .unwrap();
        let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
        let unreachable = OnChain::answering(Err("connection refused"));
        let error = cover(&sessions, &verifier, &unreachable, GLM_SERVED_AT, stale)
            .await
            .unwrap_err();
        assert!(matches!(error, PhalaError::Unavailable(_)), "{error}");
        let refused = OnChain::answering(Ok(false));
        let error = cover(&sessions, &verifier, &refused, GLM_SERVED_AT, stale)
            .await
            .unwrap_err();
        assert!(matches!(error, PhalaError::Rejected(_)), "{error}");
        cover(&sessions, &verifier, &allowing, GLM_SERVED_AT, stale)
            .await
            .unwrap();
        assert_eq!(verifier.calls(), 1);
    }

    #[tokio::test]
    async fn an_expired_appraisal_re_verifies_with_the_cached_result() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        let expired = GLM_SERVED_AT + GPU_LIFE;
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT + 1, expired)
            .await
            .unwrap();
        assert_eq!(*verifier.reused.lock().unwrap(), [false, true]);
        cover(
            &sessions,
            &verifier,
            &refresh,
            GLM_SERVED_AT + 2,
            expired + 1,
        )
        .await
        .unwrap();
        assert_eq!(verifier.calls(), 2);
    }

    #[tokio::test]
    async fn a_receipt_for_another_model_is_never_covered_by_a_cached_session() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        let other = receipt_for(
            "phala/qwen4-35b-a3b-uncensored",
            &glm_session_id(),
            GLM_SERVED_AT,
        );
        let result = sessions
            .cover(
                &other,
                &refresh,
                || Ok(GLM_SERVED_AT),
                |cached| verifier.verify(cached, GLM_SERVED_AT, GLM_SERVED_AT),
            )
            .await;
        assert!(matches!(result, Err(PhalaError::Rejected(_))), "{result:?}");
        assert_eq!(verifier.calls(), 1);
    }

    #[tokio::test]
    async fn a_queued_request_judges_the_session_at_the_time_it_gets_it() {
        use std::sync::atomic::AtomicU64;
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        let clock = AtomicU64::new(GLM_SERVED_AT);
        let now = || Ok(clock.load(Ordering::SeqCst));
        let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
        let first = sessions.cover(&receipt, &refresh, now, |cached| async {
            let verified = verifier.verify(cached, GLM_SERVED_AT, GLM_SERVED_AT).await;
            tokio::task::yield_now().await;
            clock.store(GLM_SERVED_AT + GPU_LIFE, Ordering::SeqCst);
            verified
        });
        let queued = sessions.cover(&receipt, &refresh, now, |cached| {
            verifier.verify(cached, GLM_SERVED_AT, GLM_SERVED_AT + GPU_LIFE)
        });
        let (first, queued) = tokio::join!(first, queued);
        assert!(
            matches!(first, Err(PhalaError::Unavailable(_))),
            "a result that expired before use fails retryably: {first:?}"
        );
        queued.unwrap();
        assert_eq!(*verifier.reused.lock().unwrap(), [false, true]);
    }

    #[tokio::test]
    async fn a_failed_first_verification_caches_nothing() {
        let sessions = Sessions::default();
        let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
        let refresh = OnChain::allowing();
        let failed = sessions
            .cover(
                &receipt,
                &refresh,
                || Ok(GLM_SERVED_AT),
                |_| async { Err(PhalaError::Unavailable("nras".to_owned())) },
            )
            .await;
        assert!(matches!(failed, Err(PhalaError::Unavailable(_))));
        let verifier = Verifier::new();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        assert_eq!(verifier.calls(), 1);
    }

    #[tokio::test]
    async fn sessions_too_old_to_cover_a_receipt_are_dropped_once_unused() {
        let sessions = Sessions::default();
        drop(sessions.slot("a", 100).unwrap());
        let in_use = sessions.slot("b", 100).unwrap();
        drop(sessions.slot("c", 100 + KEEP_FOR - 1).unwrap());
        assert_eq!(sessions.len(), 3);
        drop(sessions.slot("d", 100 + KEEP_FOR).unwrap());
        assert_eq!(sessions.len(), 3, "a is dropped, b is still in use");
        assert!(Arc::ptr_eq(
            &in_use,
            &sessions.slot("b", 100 + KEEP_FOR).unwrap()
        ));
    }

    #[tokio::test]
    async fn a_re_verification_that_does_not_cover_the_receipt_fails_retryably() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        let expired = GLM_SERVED_AT + GPU_LIFE;
        let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT);
        let result = sessions
            .cover(
                &receipt,
                &refresh,
                || Ok(expired),
                |cached| verifier.verify(cached, GLM_SERVED_AT, GLM_SERVED_AT),
            )
            .await;
        assert!(
            matches!(result, Err(PhalaError::Unavailable(_))),
            "{result:?}"
        );
        assert_eq!(*verifier.reused.lock().unwrap(), [false, true]);
    }

    #[test]
    fn the_session_map_is_capped_by_dropping_the_oldest_unused_entry() {
        let sessions = Sessions::default();
        let in_use = sessions.slot("first", 100).unwrap();
        for index in 1..MAX_SESSIONS {
            drop(
                sessions
                    .slot(&format!("s{index}"), 100 + index as u64)
                    .unwrap(),
            );
        }
        assert_eq!(sessions.len(), MAX_SESSIONS);
        drop(sessions.slot("next", 2000).unwrap());
        assert_eq!(sessions.len(), MAX_SESSIONS);
        assert!(Arc::ptr_eq(&in_use, &sessions.slot("first", 2000).unwrap()));
        let entries = sessions.entries.lock().unwrap();
        assert!(!entries.contains_key("s1") && entries.contains_key("s2"));
        drop(entries);

        let full = Sessions::default();
        let mut held = Vec::new();
        for index in 0..MAX_SESSIONS {
            held.push(full.slot(&format!("s{index}"), 100).unwrap());
        }
        assert!(matches!(
            full.slot("one more", 100),
            Err(PhalaError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn an_appraisal_that_expires_during_a_refresh_re_verifies() {
        let sessions = Sessions::default();
        let verifier = Verifier::new();
        let refresh = OnChain::allowing();
        cover(&sessions, &verifier, &refresh, GLM_SERVED_AT, GLM_SERVED_AT)
            .await
            .unwrap();
        let stale = GLM_SERVED_AT + ALLOW_LIST_TTL;
        let expired = GLM_SERVED_AT + GPU_LIFE;
        let times = Mutex::new(vec![expired, stale, stale, stale]);
        let clock = || Ok(times.lock().unwrap().pop().unwrap_or(expired));
        let receipt = glm_receipt_for(&glm_session_id(), GLM_SERVED_AT + 1);
        sessions
            .cover(&receipt, &refresh, clock, |cached| {
                verifier.verify(cached, GLM_SERVED_AT + 1, expired)
            })
            .await
            .unwrap();
        assert_eq!(refresh.queries().len(), 1);
        assert_eq!(*verifier.reused.lock().unwrap(), [false, true]);
    }
}
