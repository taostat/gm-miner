//! Reservations for buffered chat, image and video requests.

use std::sync::Arc;

use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{bad_request, local_error, single_header, MAX_MULTIPART_FIELDS, REQUEST_LIMIT};

const MIB: usize = 1024 * 1024;
pub(super) const BUDGET_MIB: usize = 256;

// Keep the reservation attached to the bytes even when Hyper queues a
// frame after polling the request body to completion.
struct Upload {
    bytes: Vec<u8>,
    held: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Upload {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn busy() -> anyhow::Error {
    local_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "KubeTEE upload buffers are busy",
    )
}

fn reserve(budget: &Arc<Semaphore>, mib: usize) -> Result<OwnedSemaphorePermit> {
    let count = u32::try_from(mib).map_err(|_| busy())?;
    Arc::clone(budget)
        .try_acquire_many_owned(count)
        .map_err(|_| busy())
}

impl Upload {
    fn append(&mut self, data: &[u8], budget: &Arc<Semaphore>) -> Result<()> {
        let len = self.bytes.len() + data.len();
        if len > self.bytes.capacity() {
            // Limited bounds len to 32 MiB. Grow geometrically for small
            // fragments, charging for the allocation before extending it.
            let capacity = len.next_power_of_two();
            let more = capacity
                .div_ceil(MIB)
                .saturating_sub(self.held.num_permits());
            if more > 0 {
                self.held.merge(reserve(budget, more)?);
            }
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }
}

pub(super) async fn read_request_body(body: Body, budget: &Arc<Semaphore>) -> Result<Bytes> {
    let mut upload = Upload {
        bytes: Vec::new(),
        held: reserve(budget, 1)?,
    };
    let mut body = Limited::new(body, REQUEST_LIMIT);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            if error.is::<http_body_util::LengthLimitError>() {
                local_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "KubeTEE request body exceeds the 32 MiB limit",
                )
            } else {
                bad_request("KubeTEE request body could not be read")
            }
        })?;
        if let Ok(data) = frame.into_data() {
            upload.append(&data, budget)?;
        }
    }
    Ok(Bytes::from_owner(upload))
}

pub(super) fn content_type(headers: &HeaderMap) -> Result<mime::Mime> {
    let value = single_header(headers, "content-type")
        .map_err(|_| bad_request("KubeTEE requires one Content-Type header"))?;
    let parsed = value
        .parse::<mime::Mime>()
        .map_err(|_| bad_request("KubeTEE Content-Type is malformed"))?;
    let mut names = std::collections::BTreeSet::new();
    for (name, value) in parsed.params() {
        if value.as_str().is_empty() || !names.insert(name.as_str()) {
            return Err(bad_request("KubeTEE Content-Type parameters are ambiguous"));
        }
    }
    Ok(parsed)
}

pub(super) fn video_boundary(content_type: &mime::Mime) -> Result<String> {
    let boundary = content_type
        .get_param(mime::BOUNDARY)
        .map(|value| value.as_str())
        .unwrap_or_default();
    // RFC 2046 section 5.1.1. A quoted boundary may contain internal spaces.
    if content_type.essence_str() != "multipart/form-data"
        || !(1..=70).contains(&boundary.len())
        || boundary.ends_with(' ')
        || !boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
    {
        return Err(bad_request(
            "KubeTEE video creation requires a valid multipart boundary",
        ));
    }
    Ok(format!("--{boundary}"))
}

fn malformed() -> anyhow::Error {
    bad_request("KubeTEE video multipart body is malformed")
}

// Inspect the original header sequence. A HeaderMap built with insert()
// would discard earlier Content-Disposition values before we could count them.
fn is_model(headers: &[httparse::Header<'_>]) -> Result<bool> {
    let mut dispositions = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-disposition"));
    let raw = dispositions.next().ok_or_else(malformed)?.value;
    if dispositions.next().is_some() {
        return Err(malformed());
    }
    // Disposition parameters use MIME token and quoted-string syntax.
    let raw = std::str::from_utf8(raw).map_err(|_| malformed())?;
    let disposition = format!("multipart/{raw}")
        .parse::<mime::Mime>()
        .map_err(|_| malformed())?;
    if disposition.essence_str() != "multipart/form-data" {
        return Err(malformed());
    }
    let mut name = None;
    let mut file = false;
    for (key, value) in disposition.params() {
        match key.as_str() {
            "name" if name.is_none() && !value.as_str().is_empty() => name = Some(value.as_str()),
            "filename" if !file => file = true,
            _ => return Err(malformed()),
        }
    }
    let model = name.ok_or_else(malformed)? == "model";
    if model && file {
        return Err(bad_request(
            "KubeTEE video request needs one text model field",
        ));
    }
    Ok(model)
}

/// Walk the buffered form once, borrowing even binary fields in place.
/// Accept only complete CRLF-delimited forms with a single closing delimiter.
pub(super) fn require_multipart_model(boundary: &str, body: &[u8], selector: &str) -> Result<()> {
    let delimiter = format!("\r\n{boundary}");
    let finder = memchr::memmem::Finder::new(delimiter.as_bytes());
    let mut rest = body
        .strip_prefix(boundary.as_bytes())
        .ok_or_else(malformed)?;
    let mut found = false;
    for _ in 0..MAX_MULTIPART_FIELDS {
        let part = rest.strip_prefix(b"\r\n").ok_or_else(malformed)?;
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let bounded = &part[..part.len().min(16 * 1024)];
        let httparse::Status::Complete((offset, headers)) =
            httparse::parse_headers(bounded, &mut headers).map_err(|_| malformed())?
        else {
            return Err(malformed());
        };
        if part[..offset]
            .windows(2)
            .any(|pair| pair[1] == b'\n' && pair[0] != b'\r')
        {
            return Err(malformed());
        }
        let data = &part[offset..];
        let end = finder.find(data).ok_or_else(malformed)?;
        if is_model(headers)? {
            if found || &data[..end] != selector.as_bytes() {
                return Err(bad_request(
                    "KubeTEE video requires one model matching its selector",
                ));
            }
            found = true;
        }
        rest = &data[end + delimiter.len()..];
        if matches!(rest, b"--" | b"--\r\n") {
            return if found {
                Ok(())
            } else {
                Err(bad_request(
                    "KubeTEE video request is missing its model field",
                ))
            };
        }
    }
    Err(bad_request(
        "KubeTEE video request has too many form fields",
    ))
}
