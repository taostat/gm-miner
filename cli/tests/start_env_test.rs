//! Every compose-declared variable, given hostile values, through the image's
//! start path.
//!
//! Each value must either stop the start with an error naming the variable,
//! or start cleanly with the value inert: no command it spells runs (a canary
//! file it would create never appears), and the rendered Envoy config is
//! valid JSON whose Lua compiles and does not contain the value.
#![cfg(unix)]
#![expect(
    clippy::expect_used,
    reason = "integration tests intentionally fail hard on unexpected command output"
)]

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use mlua::Lua;
use serde_json::Value;

const SECRET: &str = "test-node-secret-0001";

/// The compose file's `environment:` list: `allowed_envs` plus the rendered
/// `GM_NETWORK`.
const COMPOSE_ENV: [&str; 33] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_UPSTREAM",
    "BEDROCK_REGION",
    "BEDROCK_API_KEY",
    "BEDROCK_RUNTIME_ACCESS_KEY_ID",
    "BEDROCK_RUNTIME_SECRET_ACCESS_KEY",
    "AZURE_FOUNDRY_ENDPOINT",
    "AZURE_FOUNDRY_API_KEY",
    "AZURE_FOUNDRY_TENANT_ID",
    "AZURE_FOUNDRY_SUBSCRIPTION_ID",
    "AZURE_FOUNDRY_RESOURCE_GROUP",
    "AZURE_FOUNDRY_CLIENT_ID",
    "AZURE_FOUNDRY_CLIENT_SECRET",
    "OPENAI_API_KEY",
    "OPENAI_UPSTREAM",
    "AZURE_OPENAI_ENDPOINT",
    "AZURE_OPENAI_API_KEY",
    "AZURE_TENANT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "AZURE_RESOURCE_GROUP",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_API_KEY",
    "CHUTES_API_KEY",
    "ZAI_API_KEY",
    "MOONSHOT_API_KEY",
    "DEEPINFRA_API_KEY",
    "KUBETEE_API_KEY",
    "ENGY_API_KEY",
    "MOONMATH_API_KEY",
    "NEAR_API_KEY",
    "GM_NODE_SECRET",
    "GM_NETWORK",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli crate must live under repo root")
        .to_owned()
}

/// Values built to break shell, YAML, JSON and Lua quoting, plus path,
/// argument, encoding, terminal and size edges. `canary` is a file each
/// command-shaped value would create if anything ran it.
fn hostile_values(canary: &Path) -> Vec<Vec<u8>> {
    let c = canary.as_os_str().as_bytes();
    let with = |before: &[u8], after: &[u8]| [before, c, after].concat();
    vec![
        with(b"$(touch ", b")"),
        with(b"`touch ", b"`"),
        with(b";touch ", b""),
        with(b"|touch ", b""),
        with(b"&touch ", b""),
        with(b"x\ntouch ", b""),
        with(b"x\rtouch ", b""),
        with(b"x>", b""),
        with(b";>", b""),
        with(b"a;b>", b""),
        with(b"x|tee>", b""),
        with(b"x&&>", b""),
        with(b"]]..os.execute('touch ", b"')..[["),
        with(b"\"..os.execute(\"touch ", b"\")..\""),
        b"'".to_vec(),
        b"'\"'\"'".to_vec(),
        b"\"".to_vec(),
        b"${PATH}".to_vec(),
        b"$PATH".to_vec(),
        b"*".to_vec(),
        b"?".to_vec(),
        b"[a-z]".to_vec(),
        b"{a,b}".to_vec(),
        b"-x".to_vec(),
        b"--help".to_vec(),
        b"../../../etc/passwd".to_vec(),
        vec![b'A'; 100_000],
        b"\xff\xfe\xfd".to_vec(),
        "\u{fc}\u{202e}\u{feff}".as_bytes().to_vec(),
        b"key: value".to_vec(),
        b"{".to_vec(),
        b"x\n  key: v".to_vec(),
        b"x\"\\".to_vec(),
        b"]]".to_vec(),
        b"\x01\x02".to_vec(),
        b"\x7f".to_vec(),
        b"x\x1b[31m".to_vec(),
        b"__GM_NODE_SECRET__".to_vec(),
        b"%s%n%x".to_vec(),
        b" padded ".to_vec(),
    ]
}

/// The surrounding configuration under which `start.sh` reads `name`.
fn context(name: &str) -> Vec<(&'static str, &'static str)> {
    let mut vars = vec![
        ("GM_NETWORK", "testnet"),
        ("GM_NODE_SECRET", SECRET),
        ("GOOGLE_API_KEY", "google-key"),
    ];
    if name.starts_with("AZURE_FOUNDRY_") {
        vars.extend([
            ("ANTHROPIC_UPSTREAM", "foundry"),
            (
                "AZURE_FOUNDRY_ENDPOINT",
                "https://gm.services.ai.azure.com/",
            ),
            ("AZURE_FOUNDRY_API_KEY", "foundry-key"),
        ]);
    } else if name.starts_with("AZURE_") {
        vars.extend([
            ("OPENAI_UPSTREAM", "azure"),
            ("AZURE_OPENAI_ENDPOINT", "https://gm.openai.azure.com/"),
            ("AZURE_OPENAI_API_KEY", "azure-key"),
        ]);
    } else if name.starts_with("BEDROCK_RUNTIME_") {
        vars.extend([
            ("BEDROCK_RUNTIME_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("BEDROCK_RUNTIME_SECRET_ACCESS_KEY", "runtime/secret+key"),
        ]);
    } else if name.starts_with("BEDROCK_") {
        vars.extend([
            ("ANTHROPIC_UPSTREAM", "bedrock"),
            ("BEDROCK_REGION", "us-east-1"),
            ("BEDROCK_API_KEY", "bedrock-key"),
        ]);
    }
    vars
}

fn render_only(dir: &Path, vars: &[(OsString, OsString)]) -> (Output, Option<String>) {
    let root = repo_root();
    let out = dir.join("envoy.json");
    let _ = std::fs::remove_file(&out);
    let output = Command::new("bash")
        .arg(root.join("image/start.sh"))
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/bin:/usr/bin:/usr/local/bin")
        .env("GM_START_RENDER_ONLY", "1")
        .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
        .env("GM_ENVOY_TEMPLATE_DIR", root.join("image/envoy"))
        .env("GM_RENDERED_CONFIG", &out)
        .envs(vars.iter().map(|(name, value)| (name, value)))
        .output()
        .expect("run start.sh render-only");
    (output, std::fs::read_to_string(&out).ok())
}

fn data_plane_lua(config: &Value) -> Option<&str> {
    config["static_resources"]["listeners"]
        .as_array()?
        .iter()
        .find(|listener| listener["name"] == "ingress")?["filter_chains"][0]["filters"][0]
        ["typed_config"]["http_filters"]
        .as_array()?
        .iter()
        .find(|filter| filter["name"] == "envoy.filters.http.lua")?["typed_config"]
        ["default_source_code"]["inline_string"]
        .as_str()
}

/// Run one hostile value for one variable; return a failure description.
fn check_one(dir: &Path, name: &str, value: &[u8]) -> Option<String> {
    let canary = dir.join("canary");
    let mut vars: Vec<(OsString, OsString)> = context(name)
        .into_iter()
        .filter(|(existing, _)| *existing != name)
        .map(|(n, v)| (OsString::from(n), OsString::from(v)))
        .collect();
    vars.push((OsString::from(name), OsString::from_vec(value.to_vec())));
    let (output, rendered) = render_only(dir, &vars);
    let shown = String::from_utf8_lossy(&value[..value.len().min(40)]).into_owned();
    if canary.exists() {
        let _ = std::fs::remove_file(&canary);
        return Some(format!("{name}={shown:?}: canary command ran"));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains(['\r', '\u{1b}', '\u{1}', '\u{7f}']) {
        return Some(format!(
            "{name}={shown:?}: control character reached the log"
        ));
    }
    if !output.status.success() {
        if rendered.is_some() {
            return Some(format!(
                "{name}={shown:?}: refused start still wrote a config"
            ));
        }
        if !stderr.contains(name) {
            return Some(format!(
                "{name}={shown:?}: refusal does not name it: {stderr}"
            ));
        }
        return None;
    }
    let Some(rendered) = rendered else {
        return Some(format!(
            "{name}={shown:?}: start succeeded without a config"
        ));
    };
    let Ok(config) = serde_json::from_str::<Value>(&rendered) else {
        return Some(format!("{name}={shown:?}: rendered config is not JSON"));
    };
    let Some(lua) = data_plane_lua(&config) else {
        return Some(format!(
            "{name}={shown:?}: rendered config has no data-plane Lua"
        ));
    };
    if let Err(error) = Lua::new().load(lua).into_function() {
        return Some(format!(
            "{name}={shown:?}: data-plane Lua does not compile: {error}"
        ));
    }
    let literal_secret = name == "GM_NODE_SECRET"
        && lua.contains(&format!(
            "local expected = \"{}\"",
            String::from_utf8_lossy(value)
        ));
    let in_config = value.len() > 2 && rendered.as_bytes().windows(value.len()).any(|w| w == value);
    if in_config && !literal_secret {
        return Some(format!(
            "{name}={shown:?}: value reached the rendered config"
        ));
    }
    None
}

#[test]
fn every_compose_variable_refuses_or_neutralises_hostile_values() {
    let failures: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = COMPOSE_ENV
            .iter()
            .map(|name| {
                scope.spawn(move || {
                    let dir = tempfile::tempdir().expect("work dir");
                    let mut failures = Vec::new();
                    for value in hostile_values(&dir.path().join("canary")) {
                        failures.extend(check_one(dir.path(), name, &value));
                    }
                    failures
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("worker thread"))
            .collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The harness must be able to see a breakout: the same canary check fires
/// when a value is handed to the shell unquoted.
#[test]
fn the_canary_check_detects_a_command_that_runs() {
    let dir = tempfile::tempdir().expect("work dir");
    let canary = dir.path().join("canary");
    let value = hostile_values(&canary).remove(0);
    let status = Command::new("bash")
        .arg("-c")
        .arg(OsStr::from_bytes(&[b"eval x=", value.as_slice()].concat()))
        .status()
        .expect("run bash");
    assert!(status.success());
    assert!(
        canary.exists(),
        "calibration: unquoted eval must run the canary"
    );
}

/// Behind the start gate, the key-slot exports `start.sh` evals must still
/// carry any key byte for byte, whatever shell syntax it holds.
#[test]
fn slot_exports_carry_shell_syntax_as_literal_keys() {
    let dir = tempfile::tempdir().expect("work dir");
    let canary = dir.path().join("canary");
    let c = canary.display();
    for key in [
        format!("$(touch {c})"),
        format!("`touch {c}`"),
        format!("'$(touch {c})'"),
        format!("x'\\''$(touch {c})"),
        format!("x\ntouch {c}\n#"),
        "\"${PATH}\" \\ !! ~ * ?".to_owned(),
    ] {
        let output = Command::new("bash")
            .arg("-c")
            .arg(r#"eval "$("$0" slot-env --provider gemini --env-var GOOGLE_API_KEY)"; printf %s "$GM_GEMINI_KEY_SLOT_1""#)
            .arg(env!("CARGO_BIN_EXE_gmcli"))
            .env_clear()
            .env("PATH", "/bin:/usr/bin")
            .env("GM_NODE_SECRET", SECRET)
            .env("GOOGLE_API_KEY", &key)
            .output()
            .expect("eval slot exports");
        assert!(output.status.success(), "{key:?}: {output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), key.trim());
        assert!(!canary.exists(), "{key:?} ran a command");
    }
}

fn env_lines(output: &Output) -> BTreeSet<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_entrypoint_runs_with_only_checked_and_image_variables() {
    let output = Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .args(["start-env", "--", "/usr/bin/env"])
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .env("GM_NETWORK", "mainnet")
        .env("OPENAI_API_KEY", "sk-one;sk-two")
        .env("GM_IMAGE_VERSION", "v1")
        .env("LD_PRELOAD", "/tmp/x.so")
        .env("BASH_ENV", "/tmp/x.sh")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("GM_AZURE_VERIFY_INTERVAL_SECS", "999999")
        .env("GM_OPENAI_SLOT_IDS", "AAAAAAAAAAAA")
        .output()
        .expect("run start-env");
    assert!(output.status.success(), "{output:?}");
    let expected: BTreeSet<String> = [
        "PATH=/bin:/usr/bin",
        "GM_NETWORK=mainnet",
        "OPENAI_API_KEY=sk-one;sk-two",
        "GM_IMAGE_VERSION=v1",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(env_lines(&output), expected);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for dropped in [
        "LD_PRELOAD",
        "BASH_ENV",
        "HTTPS_PROXY",
        "GM_AZURE_VERIFY_INTERVAL_SECS",
    ] {
        assert!(stderr.contains(dropped), "{dropped} not reported: {stderr}");
    }
}

/// A value can be inert in the rendered config yet still wrong: a key is read
/// per request with `os.getenv`, so a control byte in it would only surface
/// as failed requests. The gate refuses it for every compose variable.
#[test]
fn control_bytes_are_refused_for_every_compose_variable() {
    for name in COMPOSE_ENV {
        for value in ["x\u{1}y", "x\ry", "x\u{7f}y", "x\u{1b}[31m"] {
            let output = Command::new(env!("CARGO_BIN_EXE_gmcli"))
                .args(["start-env", "--", "/usr/bin/true"])
                .env_clear()
                .env("PATH", "/bin:/usr/bin")
                .env("GM_NETWORK", "testnet")
                .env(name, value)
                .output()
                .expect("run start-env");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{name}={value:?} was accepted");
            assert!(stderr.contains(name), "{name}: {stderr}");
        }
    }
}

#[test]
fn a_refused_value_runs_nothing() {
    let dir = tempfile::tempdir().expect("work dir");
    let canary = dir.path().join("canary");
    let output = Command::new(env!("CARGO_BIN_EXE_gmcli"))
        .args(["start-env", "--", "/usr/bin/touch"])
        .arg(&canary)
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .env("GM_NETWORK", "mainnet")
        .env("ZAI_API_KEY", "key with space")
        .output()
        .expect("run start-env");
    assert!(!output.status.success());
    assert!(
        !canary.exists(),
        "the entrypoint ran despite a refused value"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ZAI_API_KEY"), "{stderr}");
    assert!(
        !stderr.contains("key with space"),
        "the refusal echoed the value: {stderr}"
    );
}

/// The image entrypoint starts `gmcli start-env` before bash, so a startup
/// file bash would read from the environment never runs.
#[test]
fn bash_startup_variables_never_reach_the_entrypoint_shell() {
    let dir = tempfile::tempdir().expect("work dir");
    let canary = dir.path().join("canary");
    let startup = dir.path().join("startup.sh");
    std::fs::write(&startup, format!("touch '{}'\n", canary.display())).expect("startup file");
    let root = repo_root();
    let run = |program: &[&OsStr]| {
        Command::new(program[0])
            .args(&program[1..])
            .env_clear()
            .env("PATH", "/bin:/usr/bin:/usr/local/bin")
            .env("BASH_ENV", &startup)
            .env("GM_START_RENDER_ONLY", "1")
            .env("GMCLI_BIN", env!("CARGO_BIN_EXE_gmcli"))
            .env("GM_ENVOY_TEMPLATE_DIR", root.join("image/envoy"))
            .env("GM_RENDERED_CONFIG", dir.path().join("envoy.json"))
            .env("GM_NETWORK", "testnet")
            .env("GOOGLE_API_KEY", "google-key")
            .output()
            .expect("run entrypoint")
    };
    let script = root.join("image/start.sh");
    let gmcli = OsStr::new(env!("CARGO_BIN_EXE_gmcli"));
    let output = run(&[
        gmcli,
        OsStr::new("start-env"),
        OsStr::new("--"),
        OsStr::new("bash"),
        script.as_os_str(),
        OsStr::new("--env-checked"),
    ]);
    assert!(output.status.success(), "{output:?}");
    assert!(!canary.exists(), "BASH_ENV ran under the image entrypoint");

    // Calibration: bash started directly does read it.
    let output = run(&[OsStr::new("bash"), script.as_os_str()]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        canary.exists(),
        "calibration: bash must read BASH_ENV when started first"
    );
}
