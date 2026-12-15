//! dstack's JSON event log, adapted to [`crate::eventlog`] replay.
//!
//! Each entry names its register (`imr` 0-3 is RTMR0-3), its SHA-384 digest,
//! and for RTMR3 the runtime event dstack measured. An RTMR3 digest is
//! recomputed as `SHA-384(le32(event_type) ‖ ":" ‖ event ‖ ":" ‖ payload)` and
//! must equal the listed one, so a named event's payload is exactly what was
//! measured. Firmware and kernel digests (RTMR0-2) are replayed as listed.

use serde::Deserialize;
use sha2::{Digest as _, Sha384};

use crate::eventlog::{self, Event, Register};
use crate::phala_verify::error::PhalaError;

const MAX_EVENTS: usize = 4096;
const RUNTIME_RTMR: usize = 3;

/// One entry of the JSON log as dstack serves it.
#[derive(Clone, Debug, Deserialize)]
pub struct JsonEvent {
    imr: usize,
    event_type: u32,
    digest: String,
    event: String,
    event_payload: String,
}

/// A JSON event log whose RTMR3 digests have been recomputed.
#[derive(Clone, Debug)]
pub struct MeasuredLog {
    events: Vec<Event>,
    runtime: Vec<(String, Vec<u8>)>,
}

impl MeasuredLog {
    /// Adapt `entries`, recomputing every RTMR3 digest.
    ///
    /// # Errors
    ///
    /// Returns [`PhalaError::EventDigest`] when an RTMR3 digest is not the hash
    /// of its fields, and [`PhalaError::Malformed`] for any other bad entry.
    pub fn new(entries: &[JsonEvent]) -> Result<Self, PhalaError> {
        if entries.len() > MAX_EVENTS {
            return Err(malformed(format!("more than {MAX_EVENTS} events")));
        }
        let mut events = Vec::with_capacity(entries.len());
        let mut runtime = Vec::new();
        for entry in entries {
            let JsonEvent {
                imr,
                event_type,
                digest,
                event,
                event_payload,
            } = entry;
            if *imr > RUNTIME_RTMR {
                return Err(malformed(format!("event extends register {imr}")));
            }
            let digest: Register = hex::decode(digest)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| malformed("an event digest is not 48 hex bytes"))?;
            let data = hex::decode(event_payload)
                .map_err(|_| malformed(format!("event {event} payload is not hex")))?;
            if *imr == RUNTIME_RTMR {
                if runtime_digest(*event_type, event, &data) != digest {
                    return Err(PhalaError::EventDigest(event.clone()));
                }
                runtime.push((event.clone(), data.clone()));
            }
            events.push(Event {
                rtmr: *imr,
                event_type: *event_type,
                digest,
                data,
            });
        }
        Ok(Self { events, runtime })
    }

    /// RTMR0-3 as the log replays them.
    #[must_use]
    pub fn registers(&self) -> [Register; 4] {
        eventlog::replay(&self.events)
    }

    /// The payload of the one RTMR3 event called `name`.
    ///
    /// # Errors
    ///
    /// Returns [`PhalaError::Malformed`] when the log measures `name` never
    /// or more than once.
    pub fn runtime_event(&self, name: &str) -> Result<&[u8], PhalaError> {
        let mut found = self
            .runtime
            .iter()
            .filter(|(event, _)| event == name)
            .map(|(_, payload)| payload.as_slice());
        match (found.next(), found.next()) {
            (Some(payload), None) => Ok(payload),
            (None, None | Some(_)) => Err(malformed(format!("no {name} event"))),
            (Some(_), Some(_)) => Err(malformed(format!("{name} is measured twice"))),
        }
    }
}

fn runtime_digest(event_type: u32, event: &str, payload: &[u8]) -> Register {
    let mut hasher = Sha384::new();
    hasher.update(event_type.to_le_bytes());
    hasher.update(b":");
    hasher.update(event.as_bytes());
    hasher.update(b":");
    hasher.update(payload);
    hasher.finalize().into()
}

fn malformed(detail: impl std::fmt::Display) -> PhalaError {
    PhalaError::malformed("event log", detail)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test values fail the test")]
mod tests {
    use super::*;

    fn runtime(event: &str, payload: &[u8]) -> JsonEvent {
        JsonEvent {
            imr: 3,
            event_type: 0x0800_0001,
            digest: hex::encode(runtime_digest(0x0800_0001, event, payload)),
            event: event.to_owned(),
            event_payload: hex::encode(payload),
        }
    }

    #[test]
    fn runtime_events_replay_into_rtmr3() {
        let log = MeasuredLog::new(&[runtime("app-id", b"\x01"), runtime("x", b"")]).unwrap();
        let first = runtime_digest(0x0800_0001, "app-id", b"\x01");
        let second = runtime_digest(0x0800_0001, "x", b"");
        let once: Register = Sha384::digest([[0; 48], first].concat()).into();
        let twice: Register = Sha384::digest([once, second].concat()).into();
        assert_eq!(log.registers()[3], twice);
        assert_eq!(log.runtime_event("app-id").unwrap(), b"\x01");
    }

    #[test]
    fn a_runtime_digest_that_is_not_its_hash_fails_closed() {
        let mut entry = runtime("compose-hash", b"\xaa");
        entry.event_payload = "ab".to_owned();
        assert_eq!(
            MeasuredLog::new(&[entry]).unwrap_err(),
            PhalaError::EventDigest("compose-hash".to_owned())
        );
    }

    #[test]
    fn a_missing_or_repeated_event_fails_closed() {
        let log = MeasuredLog::new(&[runtime("a", b""), runtime("a", b"")]).unwrap();
        assert!(log.runtime_event("a").is_err());
        assert!(log.runtime_event("b").is_err());
    }

    #[test]
    fn a_register_beyond_rtmr3_fails_closed() {
        let mut entry = runtime("a", b"");
        entry.imr = 4;
        assert!(MeasuredLog::new(&[entry]).is_err());
    }
}
