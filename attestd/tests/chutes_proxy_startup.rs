#![cfg(unix)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::process::Command;

#[test]
fn invalid_key_encoding_is_reported_without_the_credential() -> anyhow::Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_gm-chutes-verify-proxy"))
        .env(
            "CHUTES_API_KEY",
            OsStr::from_bytes(b"sample-credential\xff"),
        )
        .env("RUST_LOG", "error")
        .output()?;
    anyhow::ensure!(!output.status.success(), "invalid credential accepted");
    let logs = String::from_utf8_lossy(&output.stdout).to_string()
        + &String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(
        logs.contains("CHUTES_API_KEY"),
        "missing credential diagnostic"
    );
    anyhow::ensure!(!logs.contains("sample-credential"), "credential in logs");
    Ok(())
}
