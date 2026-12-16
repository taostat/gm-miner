//! Server-sent-event pieces shared by the proxies that hold a chat stream's
//! billed tail until it verifies.

use anyhow::{ensure, Context, Result};
use serde_json::Value;

/// The longest upstream event line a proxy buffers.
pub(crate) const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Append one `data:` event.
pub(crate) fn emit(output: &mut Vec<u8>, data: &str) {
    output.extend_from_slice(b"data: ");
    output.extend_from_slice(data.as_bytes());
    output.extend_from_slice(b"\n\n");
}

/// The terminal usage frame is what the request is billed on: it must carry
/// non-negative integer prompt and completion counts, and a total, if given,
/// equal to their sum.
pub(crate) fn require_billable(usage: &Value) -> Result<()> {
    let count = |name: &str| {
        usage
            .get(name)
            .and_then(Value::as_u64)
            .with_context(|| format!("terminal usage has no integer {name}"))
    };
    let prompt = count("prompt_tokens")?;
    let completion = count("completion_tokens")?;
    if usage.get("total_tokens").is_some() {
        ensure!(
            Some(count("total_tokens")?) == prompt.checked_add(completion),
            "terminal usage total_tokens is not prompt_tokens + completion_tokens"
        );
    }
    Ok(())
}
