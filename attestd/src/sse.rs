//! Server-sent-event pieces shared by the proxies that hold a chat stream's
//! billed tail until it verifies.

/// The longest upstream event line a proxy buffers.
pub(crate) const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Append one `data:` event.
pub(crate) fn emit(output: &mut Vec<u8>, data: &str) {
    output.extend_from_slice(b"data: ");
    output.extend_from_slice(data.as_bytes());
    output.extend_from_slice(b"\n\n");
}
