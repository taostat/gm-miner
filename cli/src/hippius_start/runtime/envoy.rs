use anyhow::{ensure, Context as _, Result};
use serde_json::{json, Value};

use super::Mode;

fn require_canary_routing(hcm: &mut serde_json::Map<String, Value>) -> Result<()> {
    // The shared filter verifies the slot value, but permits a default
    // slot for ordinary traffic and then removes the selector.
    let guard = r#"function envoy_on_request(handle)
  local headers = handle:headers()
  if (headers:get(":path") or ""):match("^[^?]*") == "/v1/chat/completions" and
     (headers:getNumValues("x-gm-provider") ~= 1 or headers:get("x-gm-provider") ~= "openai" or
      headers:getNumValues("x-gm-upstream-slot") ~= 1) then
    handle:respond({[":status"]="421"}, "")
  end
end"#;
    hcm.get_mut("http_filters")
        .and_then(Value::as_array_mut)
        .context("missing HTTP filters")?
        .insert(
            0,
            json!({"name":"envoy.filters.http.lua","typed_config":{
                "@type":"type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
                "default_source_code":{"inline_string":guard}
            }}),
        );
    Ok(())
}

fn canary_routes(unavailable: Value) -> Vec<Value> {
    vec![
        unavailable,
        json!({"match":{"path":"/v1/chat/completions","headers":[
                {"name":":method","string_match":{"exact":"POST"}}]},
                "response_headers_to_add":[{"header":{"key":"content-type","value":"text/event-stream"},
                    "append_action":"OVERWRITE_IF_EXISTS_OR_ADD"}],
                "direct_response":{"status":200,"body":{"inline_string":"data: [DONE]\n\n"}}}),
        json!({"match":{"prefix":"/"},"direct_response":{"status":404}}),
    ]
}

pub(super) fn configure(mut base: Value, mode: Mode) -> Result<String> {
    let resources = &mut base["static_resources"];
    let mut ingress = resources["listeners"]
        .as_array_mut()
        .and_then(|listeners| listeners.iter_mut().find(|l| l["name"] == "ingress"))
        .context("missing ingress")?
        .take();
    ensure!(ingress["address"]["socket_address"]["port_value"] == 8080);
    let [chain] = ingress["filter_chains"]
        .as_array_mut()
        .context("missing chains")?
        .as_mut_slice()
    else {
        anyhow::bail!("expected one ingress chain")
    };
    let chain = chain.as_object_mut().context("invalid ingress chain")?;
    // The guest terminates TLS. AUTO infers cleartext HTTP/2 from its connection preface.
    chain.remove("transport_socket");
    chain.remove("transport_socket_connect_timeout");
    let hcm = chain
        .get_mut("filters")
        .and_then(Value::as_array_mut)
        .and_then(|filters| {
            filters
                .iter_mut()
                .find(|f| f["name"] == "envoy.filters.network.http_connection_manager")
        })
        .and_then(|filter| filter["typed_config"].as_object_mut())
        .context("missing HTTP connection manager")?;
    ensure!(hcm["codec_type"] == "AUTO");
    hcm.remove("access_log");
    if mode == Mode::Canary {
        require_canary_routing(hcm)?;
    }
    let routes = hcm
        .get_mut("route_config")
        .and_then(|config| config.pointer_mut("/virtual_hosts/0/routes"))
        .and_then(Value::as_array_mut)
        .context("missing routes")?;

    // Shared Lua exempts this path from node auth. Never let it fall through to a provider.
    let unavailable =
        json!({"match":{"path":"/attestation/info"},"direct_response":{"status":404}});
    let clusters = if mode == Mode::Canary {
        // Keep the real Lua node and slot checks, with no upstream clusters.
        *routes = canary_routes(unavailable);
        json!([])
    } else if matches!(mode, Mode::Pilot | Mode::Local) {
        let mut openai = routes
            .iter_mut()
            .find(|r| r["route"]["cluster"] == "openai")
            .context("missing OpenAI route")?
            .take();
        let matcher = openai["match"]
            .as_object_mut()
            .context("missing OpenAI match")?;
        matcher.remove("prefix");
        matcher.insert("path".into(), json!("/v1/chat/completions"));
        matcher
            .get_mut("headers")
            .and_then(Value::as_array_mut)
            .context("missing provider matcher")?
            .push(json!({"name":":method","string_match":{"exact":"POST"}}));
        openai["route"] = json!({"cluster":"mock","host_rewrite_literal":"mock","timeout":"1800s"});
        *routes = vec![
            unavailable,
            openai,
            json!({"match":{"prefix":"/"},"direct_response":{"status":501}}),
        ];
        let (kind, address) = if mode == Mode::Pilot {
            ("STATIC", "127.0.0.1")
        } else {
            ("LOGICAL_DNS", "mock")
        };
        json!([{
            "name":"mock","type":kind,"connect_timeout":"5s","dns_lookup_family":"V4_ONLY",
            "load_assignment":{"cluster_name":"mock","endpoints":[{"lb_endpoints":[{
                "endpoint":{"address":{"socket_address":{"address":address,"port_value":8081}}}
            }]}]}
        }])
    } else {
        let route = routes
            .iter_mut()
            .find(|r| r["route"]["cluster"] == "attestd")
            .context("missing attestation route")?;
        *route = unavailable;
        let mut clusters = resources["clusters"].take();
        clusters
            .as_array_mut()
            .context("missing clusters")?
            .retain(|c| c["name"] != "attestd" && c["name"] != "metrics_admin");
        clusters
    };
    let config = json!({
        "overload_manager": base["overload_manager"],
        "static_resources": {"listeners":[ingress],"clusters":clusters}
    });
    serde_json::to_string(&config).context("serialize Envoy config")
}

#[cfg(target_os = "linux")]
fn config_file(config: &str) -> Result<tempfile::NamedTempFile> {
    use std::io::Write as _;

    // Envoy refuses /dev/stdin and /proc/self/fd. The private mount dies with the container.
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    let mut file = tempfile::Builder::new()
        .suffix(".json")
        .tempfile_in("/run/gm-preview")?;
    ensure!(
        rustix::fs::fstatfs(file.as_file())?.f_type == TMPFS_MAGIC,
        "local test requires tmpfs"
    );
    file.write_all(config.as_bytes())?;
    Ok(file)
}

#[cfg(target_os = "linux")]
fn command(file: &tempfile::NamedTempFile, mode: Mode) -> std::process::Command {
    use std::process::{Command, Stdio};

    let mut envoy = Command::new(if mode == Mode::Pilot {
        "/tmp/gm/envoy"
    } else {
        "/usr/local/bin/envoy"
    });
    envoy
        .env_clear()
        .env("GM_OPENAI_KEY_SLOT_1", super::TEST_KEY)
        .arg("-c")
        .arg(file.path())
        .args([
            "--disable-hot-restart",
            "--log-level",
            "off",
            "--concurrency",
            "2",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    envoy
}

#[cfg(target_os = "linux")]
pub(super) fn launch_local(base: Value, mode: Mode) -> Result<()> {
    use std::os::unix::process::CommandExt as _;

    // Validate the full candidate without network I/O. Only the mock config may serve.
    ensure!(mode != Mode::Disabled);
    let candidate = config_file(&configure(base.clone(), Mode::Disabled)?)?;
    let status = command(&candidate, mode)
        .args(["--mode", "validate"])
        .status()?;
    ensure!(status.success(), "Envoy rejected the Hippius candidate");
    candidate.close()?;
    let local = config_file(&configure(base, mode)?)?;
    let error = command(&local, mode).exec();
    Err(error).context("launch local test Envoy")
}

#[cfg(not(target_os = "linux"))]
pub(super) fn launch_local(_base: Value, _mode: Mode) -> Result<()> {
    anyhow::bail!("local test requires a Linux container")
}
