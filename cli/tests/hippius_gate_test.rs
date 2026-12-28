//! Test the shipped command surface independently of the build script's cfg.
#![expect(
    clippy::expect_used,
    reason = "a missing test binary is a test failure"
)]

use std::process::{Command, Output};
use tempfile::tempdir;

fn run(args: &[&str]) -> Output {
    let dir = tempdir().expect("private config");
    let output = Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .env("GMCLI_CONFIG_DIR", dir.path())
        .env("HIPPIUS_PROFILE", "test")
        .env("GMCLI_BUILD_HIPPIUS_PREVIEW", "1")
        .env("CARGO_FEATURE_HIPPIUS_PREVIEW", "1")
        .env("PATH", dir.path())
        .args(args)
        .output()
        .expect("run gmcli");
    assert_eq!(dir.path().read_dir().expect("read config").count(), 0);
    output
}

#[test]
fn preview_requires_an_opted_in_development_build() {
    let preview = cfg!(all(feature = "hippius-preview", debug_assertions));
    for args in [
        &["--help"][..],
        &["init", "--help"],
        &["doctor", "--help"],
        &["deploy", "--help"],
        &["worker", "--help"],
        &["worker", "add", "--help"],
        &["worker", "list", "--help"],
        &["worker", "remove", "--help"],
    ] {
        let out = run(args);
        assert!(out.status.success(), "{args:?} {out:?}");
        let help = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        if args == ["deploy", "--help"] {
            assert!(help.contains("phala"));
            assert_eq!(help.contains("--cloud"), preview);
        }
        if !preview {
            for keyword in [
                "hippius",
                "--cloud",
                "--prepare-only",
                "--launch-canary",
                "--delete-canary",
                "--secret-name",
                "--region",
                "--local",
                "reconcile",
                "rehearse",
                "resume",
            ] {
                assert!(!help.contains(keyword), "{args:?} advertises {keyword}");
            }
        }
    }

    // Trailing --help ensures an accidental exposure cannot execute a command.
    for args in [
        &["init", "--cloud", "hippius", "--help"][..],
        &["doctor", "--cloud", "hippius", "--help"],
        &["deploy", "--cloud", "hippius", "--help"],
        &["deploy", "--prepare-only", "--help"],
        &["deploy", "--launch-canary", "project", "--help"],
        &["deploy", "--region", "FR", "--help"],
        &["deploy", "--secret-name", "OPENAI_API_KEY", "--help"],
        &["worker", "add", "--cloud", "hippius", "--help"],
        &["worker", "list", "--local", "--help"],
        &[
            "worker",
            "remove",
            "example",
            "--delete-canary",
            "vm-1",
            "--yes",
            "--help",
        ],
        &["worker", "resume", "example", "--help"],
        &["worker", "resume", "example", "--wait-ip", "--help"],
        &[
            "worker",
            "resume",
            "example",
            "--provision-canary",
            "--help",
        ],
        &[
            "worker",
            "resume",
            "example",
            "--gateway-fixture",
            "file",
            "--help",
        ],
        &[
            "worker",
            "resume",
            "example",
            "--canary-candidate",
            "file",
            "--help",
        ],
        &["worker", "reconcile", "--help"],
        &["worker", "rehearse", "example", "--help"],
        &["hippius-start", "--help"],
        &["hippius-start", "--local-test", "--help"],
        &["hippius-start", "--pilot-test", "--help"],
        &["hippius-start", "--testnet-canary", "--help"],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(if preview { 0 } else { 2 }),
            "{args:?} {out:?}"
        );
    }
}
