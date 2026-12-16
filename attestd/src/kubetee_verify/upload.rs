//! Reservations for buffered chat, image and video requests.

use std::sync::Arc;

use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use http_body_util::{BodyExt as _, Limited};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{bad_request, local_error, REQUEST_LIMIT};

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

// multer copies the complete input frame into its own BytesMut before
// yielding the first field. The original remains live for forwarding.
pub(super) fn reserve_multipart_copy(
    budget: &Arc<Semaphore>,
    bytes: usize,
) -> Result<OwnedSemaphorePermit> {
    reserve(budget, bytes.div_ceil(MIB))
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
