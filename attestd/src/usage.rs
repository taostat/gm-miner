//! Checks on the usage a verified response is billed on.

use anyhow::{ensure, Context, Result};
use serde_json::Value;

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

pub(crate) fn usage_total(usage: &Value) -> u64 {
    let count = |name: &str| usage.get(name).and_then(Value::as_u64);
    count("total_tokens").unwrap_or_else(|| {
        count("prompt_tokens")
            .unwrap_or(0)
            .saturating_add(count("completion_tokens").unwrap_or(0))
    })
}
